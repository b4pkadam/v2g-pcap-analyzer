/**
 * Network layer parser (Ethernet / VLAN / Linux SLL / IPv4 / IPv6 / TCP)
 * that routes 0x88E1 SLAC frames and reassembles TCP V2GTP payloads.
 */

import { bytesToHex } from './slacDecoder.js';

function macColon(bytes, off) {
  return bytesToHex(bytes.subarray(off, off + 6), ':');
}

function unwrapLinkLayer(linkType, data) {
  if (linkType === 1) {
    if (data.length < 14) return null;
    const dstMac = macColon(data, 0);
    const srcMac = macColon(data, 6);
    let off = 12;
    let ethType = (data[off] << 8) | data[off + 1];
    off += 2;
    while ((ethType === 0x8100 || ethType === 0x88a8) && off + 4 <= data.length) {
      ethType = (data[off + 2] << 8) | data[off + 3];
      off += 4;
    }
    return { ethType, srcMac, dstMac, payload: data.subarray(off) };
  }
  if (linkType === 113 && data.length >= 16) {
    const ethType = (data[14] << 8) | data[15];
    return { ethType, srcMac: macColon(data, 6), dstMac: '', payload: data.subarray(16) };
  }
  if (linkType === 276 && data.length >= 20) {
    const ethType = (data[0] << 8) | data[1];
    return { ethType, srcMac: macColon(data, 12), dstMac: '', payload: data.subarray(20) };
  }
  if (linkType === 101 && data.length >= 1) {
    const ver = data[0] >> 4;
    return { ethType: ver === 6 ? 0x86dd : 0x0800, srcMac: '', dstMac: '', payload: data };
  }
  return null;
}

function extractIpTcp(ethType, ipBytes) {
  if (ethType === 0x0800) {
    if (ipBytes.length < 20) return null;
    const ihl = (ipBytes[0] & 0x0f) * 4;
    const rawTot = (ipBytes[2] << 8) | ipBytes[3];
    const totLen = rawTot === 0 ? ipBytes.length : Math.min(ipBytes.length, rawTot);
    const proto = ipBytes[9];
    if (proto !== 6 || ihl < 20 || totLen < ihl + 20) return null;
    const srcIp = `${ipBytes[12]}.${ipBytes[13]}.${ipBytes[14]}.${ipBytes[15]}`;
    const dstIp = `${ipBytes[16]}.${ipBytes[17]}.${ipBytes[18]}.${ipBytes[19]}`;
    return { srcIp, dstIp, tcpBytes: ipBytes.subarray(ihl, totLen) };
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
    if (nextHdr !== 6 || off + 20 > end) return null;
    const srcIp = bytesToHex(ipBytes.subarray(8, 24), ':');
    const dstIp = bytesToHex(ipBytes.subarray(24, 40), ':');
    return { srcIp, dstIp, tcpBytes: ipBytes.subarray(off, end) };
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

    const ipTcp = extractIpTcp(l2.ethType, l2.payload);
    if (!ipTcp) continue;

    const { tcpBytes, srcIp, dstIp } = ipTcp;
    const sport = (tcpBytes[0] << 8) | tcpBytes[1];
    const dport = (tcpBytes[2] << 8) | tcpBytes[3];
    const seq =
      ((tcpBytes[4] << 24) >>> 0) +
      (tcpBytes[5] << 16) +
      (tcpBytes[6] << 8) +
      tcpBytes[7];
    const dataOff = (tcpBytes[12] >> 4) * 4;
    if (dataOff < 20 || dataOff > tcpBytes.length) continue;

    const appData = tcpBytes.subarray(dataOff);
    if (!appData.length) continue;

    const flowKey = `${srcIp}:${sport}->${dstIp}:${dport}`;
    let stream = tcpStreams.get(flowKey);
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

  return { slacRawFrames, v2gtpFrames, hasTlsRecords };
}
