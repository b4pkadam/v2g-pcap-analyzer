/**
 * Network layer parser (Ethernet / VLAN / Linux SLL / IPv4 / IPv6 / TCP)
 * that routes 0x88E1 SLAC frames and reassembles TCP V2GTP payloads.
 */

import { bytesToHex } from './slacDecoder.js';

function macColon(bytes, off) {
  return bytesToHex(bytes.subarray(off, off + 6), ':');
}

function stripVlans(ethType, payload) {
  let off = 0;
  let et = ethType;
  while ((et === 0x8100 || et === 0x88a8) && off + 4 <= payload.length) {
    et = (payload[off + 2] << 8) | payload[off + 3];
    off += 4;
  }
  return { ethType: et, payload: off ? payload.subarray(off) : payload };
}

function unwrapLinkLayer(linkType, data) {
  if (linkType === 1) {
    if (data.length < 14) return null;
    const dstMac = macColon(data, 0);
    const srcMac = macColon(data, 6);
    const rawEt = (data[12] << 8) | data[13];
    const { ethType, payload } = stripVlans(rawEt, data.subarray(14));
    return { ethType, srcMac, dstMac, payload };
  }
  if (linkType === 113 && data.length >= 16) {
    const rawEt = (data[14] << 8) | data[15];
    const { ethType, payload } = stripVlans(rawEt, data.subarray(16));
    return { ethType, srcMac: macColon(data, 6), dstMac: '', payload };
  }
  if (linkType === 276 && data.length >= 20) {
    const rawEt = (data[0] << 8) | data[1];
    const { ethType, payload } = stripVlans(rawEt, data.subarray(20));
    return { ethType, srcMac: macColon(data, 12), dstMac: '', payload };
  }
  if (linkType === 0 || linkType === 108) {
    // DLT_NULL / DLT_LOOP: 4-byte protocol family header followed directly by IPv4 or IPv6
    if (data.length < 5) return null;
    const ver = data[4] >> 4;
    if (ver !== 4 && ver !== 6) return null;
    return { ethType: ver === 6 ? 0x86dd : 0x0800, srcMac: '', dstMac: '', payload: data.subarray(4) };
  }
  if ((linkType === 101 || linkType === 12) && data.length >= 1) {
    const ver = data[0] >> 4;
    return { ethType: ver === 6 ? 0x86dd : 0x0800, srcMac: '', dstMac: '', payload: data };
  }
  return null;
}

function extractIpTransport(ethType, ipBytes) {
  if (ethType === 0x0800) {
    if (ipBytes.length < 20) return null;
    const ihl = (ipBytes[0] & 0x0f) * 4;
    const rawTot = (ipBytes[2] << 8) | ipBytes[3];
    const totLen = rawTot === 0 ? ipBytes.length : Math.min(ipBytes.length, rawTot);
    const proto = ipBytes[9];
    if ((proto !== 6 && proto !== 17) || ihl < 20) return null;
    const minL4 = proto === 6 ? 20 : 8;
    if (totLen < ihl + minL4) return null;
    const srcIp = `${ipBytes[12]}.${ipBytes[13]}.${ipBytes[14]}.${ipBytes[15]}`;
    const dstIp = `${ipBytes[16]}.${ipBytes[17]}.${ipBytes[18]}.${ipBytes[19]}`;
    return { proto, srcIp, dstIp, l4Bytes: ipBytes.subarray(ihl, totLen) };
  }

  if (ethType === 0x86dd) {
    if (ipBytes.length < 40) return null;
    const rawPlen = (ipBytes[4] << 8) | ipBytes[5];
    let nextHdr = ipBytes[6];
    let off = 40;
    const end = rawPlen === 0 ? ipBytes.length : Math.min(ipBytes.length, 40 + rawPlen);

    // Walk IPv6 extension headers when present
    const extHdrs = new Set([0, 43, 44, 51, 50, 60]);
    while (extHdrs.has(nextHdr) && off + 8 <= end) {
      const hdrNext = ipBytes[off];
      const hdrLen = nextHdr === 44 ? 8 : (ipBytes[off + 1] + 1) * 8;
      nextHdr = hdrNext;
      off += hdrLen;
    }
    const minL4 = nextHdr === 6 ? 20 : 8;
    if ((nextHdr !== 6 && nextHdr !== 17) || off + minL4 > end) return null;
    const srcIp = bytesToHex(ipBytes.subarray(8, 24), ':');
    const dstIp = bytesToHex(ipBytes.subarray(24, 40), ':');
    return { proto: nextHdr, srcIp, dstIp, l4Bytes: ipBytes.subarray(off, end) };
  }

  return null;
}

/**
 * Reassemble TCP streams and extract V2GTP PDUs + raw SLAC frames.
 */
export function extractProtocolFrames(parsedCapture) {
  const slacRawFrames = [];
  const tcpStreams = new Map(); // flowKey -> { nextSeq, pending: Map<seq, seg>, ... }
  const v2gtpFrames = [];
  let hasTlsRecords = false;

  const appendStreamBytes = (stream, seg, frameNo, tsRel, sport, dport, srcIp, dstIp) => {
    if (!seg.length) return;
    // Detect TLS Record Layer (Handshake 0x16 / ApplicationData 0x17 with TLS 1.x version 0x0301..0x0304)
    if (
      seg.length >= 5 &&
      (seg[0] === 0x16 || seg[0] === 0x17) &&
      seg[1] === 0x03 &&
      seg[2] >= 0x00 &&
      seg[2] <= 0x04 &&
      (sport === 15118 || dport === 15118 || sport >= 49152 || dport >= 49152)
    ) {
      hasTlsRecords = true;
      stream.hasTlsRecords = true;
    }
    stream.segments.push({
      startByte: stream.bufLen,
      frameNo,
      tsRel,
      sport,
      dport,
      srcIp,
      dstIp,
      len: seg.length,
    });
    const combined = new Uint8Array(stream.bufLen + seg.length);
    if (stream.bufLen) combined.set(stream.buf, 0);
    combined.set(seg, stream.bufLen);
    stream.buf = combined;
    stream.bufLen = combined.length;

    // Do not scan encrypted TLS record bytes for plaintext V2GTP magic (avoids false hits)
    if (stream.hasTlsRecords) {
      stream.readOff = stream.bufLen;
      return;
    }

    // Drain complete V2GTP PDUs
    while (stream.readOff + 8 <= stream.bufLen) {
      const p = stream.readOff;
      const ver = stream.buf[p];
      const inv = stream.buf[p + 1];
      if (ver !== 0x01 || inv !== 0xfe) {
        // Resynchronize one byte forward if junk precedes V2GTP
        stream.readOff += 1;
        continue;
      }
      const payloadType = (stream.buf[p + 2] << 8) | stream.buf[p + 3];
      const payloadLen =
        ((stream.buf[p + 4] << 24) >>> 0) +
        (stream.buf[p + 5] << 16) +
        (stream.buf[p + 6] << 8) +
        stream.buf[p + 7];

      if (payloadLen > 262144) {
        stream.readOff += 1;
        continue;
      }
      if (p + 8 + payloadLen > stream.bufLen) {
        break; // Wait for next TCP segment
      }

      const fullBytes = stream.buf.slice(p, p + 8 + payloadLen);
      const exiBytes = fullBytes.subarray(8);
      // Locate owning frame/timestamp where the V2GTP header starts
      let owner = stream.segments[0];
      for (const s of stream.segments) {
        if (p >= s.startByte && p < s.startByte + s.len) {
          owner = s;
          break;
        }
      }
      v2gtpFrames.push({
        frameNo: owner.frameNo,
        tsRel: owner.tsRel,
        sport: owner.sport,
        dport: owner.dport,
        srcIp: owner.srcIp,
        dstIp: owner.dstIp,
        payloadType,
        payloadLen,
        fullBytes,
        exiBytes,
      });
      stream.readOff = p + 8 + payloadLen;
    }
  };

  for (const pkt of parsedCapture.packets) {
    const l2 = unwrapLinkLayer(pkt.linkType, pkt.data);
    if (!l2) continue;

    if (l2.ethType === 0x88e1) {
      slacRawFrames.push({
        frameNo: pkt.frameNo,
        tsRel: pkt.tsRel,
        srcMac: l2.srcMac,
        dstMac: l2.dstMac,
        payload: l2.payload,
      });
      continue;
    }

    const ipL4 = extractIpTransport(l2.ethType, l2.payload);
    if (!ipL4) continue;

    const { proto, l4Bytes, srcIp, dstIp } = ipL4;

    // Extract UDP V2GTP / SDP frames (SECCDiscoveryReq 0x9000 / SECCDiscoveryRes 0x9001)
    if (proto === 17) {
      const sport = (l4Bytes[0] << 8) | l4Bytes[1];
      const dport = (l4Bytes[2] << 8) | l4Bytes[3];
      const udpPl = l4Bytes.subarray(8);
      if (udpPl.length >= 8 && udpPl[0] === 0x01 && udpPl[1] === 0xfe) {
        const payloadType = (udpPl[2] << 8) | udpPl[3];
        const payloadLen =
          ((udpPl[4] << 24) >>> 0) + (udpPl[5] << 16) + (udpPl[6] << 8) + udpPl[7];
        if (8 + payloadLen <= udpPl.length) {
          const fullBytes = udpPl.slice(0, 8 + payloadLen);
          v2gtpFrames.push({
            frameNo: pkt.frameNo,
            tsRel: pkt.tsRel,
            sport,
            dport,
            srcIp,
            dstIp,
            payloadType,
            payloadLen,
            fullBytes,
            exiBytes: fullBytes.subarray(8),
          });
        }
      }
      continue;
    }

    const tcpBytes = l4Bytes;
    const sport = (tcpBytes[0] << 8) | tcpBytes[1];
    const dport = (tcpBytes[2] << 8) | tcpBytes[3];
    const seq =
      ((tcpBytes[4] << 24) >>> 0) +
      (tcpBytes[5] << 16) +
      (tcpBytes[6] << 8) +
      tcpBytes[7];
    const dataOff = (tcpBytes[12] >> 4) * 4;
    const tcpFlags = tcpBytes[13];
    const isSyn = (tcpFlags & 0x02) !== 0;
    if (dataOff < 20 || dataOff > tcpBytes.length) continue;

    const appData = tcpBytes.subarray(dataOff);
    const flowKey = `${srcIp}:${sport}->${dstIp}:${dport}`;
    let stream = tcpStreams.get(flowKey);

    if (isSyn) {
      // Reset/initialize TCP stream sequence on new SYN (handles reconnects reusing same ports)
      if (stream && stream.pending.size) {
        const leftover = [...stream.pending.entries()].sort((a, b) => ((a[0] - b[0]) | 0));
        for (const [segSeq, seg] of leftover) {
          if (segSeq !== stream.nextSeq) stream.readOff = stream.bufLen;
          appendStreamBytes(stream, seg.appData, seg.frameNo, seg.tsRel, seg.sport, seg.dport, seg.srcIp, seg.dstIp);
          stream.nextSeq = (segSeq + seg.appData.length) >>> 0;
        }
      }
      stream = {
        nextSeq: (seq + 1 + appData.length) >>> 0,
        pending: new Map(),
        buf: new Uint8Array(0),
        bufLen: 0,
        readOff: 0,
        segments: [],
      };
      tcpStreams.set(flowKey, stream);
      if (appData.length) {
        appendStreamBytes(stream, appData, pkt.frameNo, pkt.tsRel, sport, dport, srcIp, dstIp);
      }
      continue;
    }

    if (!appData.length) continue;

    if (!stream) {
      stream = {
        nextSeq: seq,
        pending: new Map(),
        buf: new Uint8Array(0),
        bufLen: 0,
        readOff: 0,
        segments: [],
      };
      tcpStreams.set(flowKey, stream);
    }

    if (seq === stream.nextSeq) {
      appendStreamBytes(stream, appData, pkt.frameNo, pkt.tsRel, sport, dport, srcIp, dstIp);
      stream.nextSeq = (seq + appData.length) >>> 0;
      while (stream.pending.has(stream.nextSeq)) {
        const queued = stream.pending.get(stream.nextSeq);
        stream.pending.delete(stream.nextSeq);
        appendStreamBytes(stream, queued.appData, queued.frameNo, queued.tsRel, sport, dport, srcIp, dstIp);
        stream.nextSeq = (stream.nextSeq + queued.appData.length) >>> 0;
      }
    } else if (((seq - stream.nextSeq) | 0) < 0) {
      // Handle partial overlap on retransmitted segment
      const overlap = (stream.nextSeq - seq) >>> 0;
      if (overlap < appData.length) {
        const fresh = appData.subarray(overlap);
        appendStreamBytes(stream, fresh, pkt.frameNo, pkt.tsRel, sport, dport, srcIp, dstIp);
        stream.nextSeq = (stream.nextSeq + fresh.length) >>> 0;
      }
    } else {
      // Out-of-order segment buffered until gap closes
      stream.pending.set(seq, { appData: new Uint8Array(appData), frameNo: pkt.frameNo, tsRel: pkt.tsRel, sport, dport, srcIp, dstIp });
    }
  }

  // Drain any remaining buffered TCP segments if packets were dropped mid-capture
  for (const stream of tcpStreams.values()) {
    if (!stream.pending.size) continue;
    const leftover = [...stream.pending.entries()].sort((a, b) => ((a[0] - b[0]) | 0));
    for (const [segSeq, seg] of leftover) {
      if (segSeq !== stream.nextSeq) {
        stream.readOff = stream.bufLen; // Skip lost gap before scanning for V2GTP magic
      }
      appendStreamBytes(stream, seg.appData, seg.frameNo, seg.tsRel, seg.sport, seg.dport, seg.srcIp, seg.dstIp);
      stream.nextSeq = (segSeq + seg.appData.length) >>> 0;
    }
  }

  return { slacRawFrames, v2gtpFrames, hasTlsRecords, tcpStreams };
}
