/**
 * Pure-browser PCAP and PCAPNG binary parser.
 * Supports microsecond/nanosecond classic PCAP and little/big-endian PCAPNG.
 */

export function parseCaptureFile(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.length < 24) {
    throw new Error('File too small (<24 bytes) to be a valid PCAP/PCAPNG capture.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magicLE = view.getUint32(0, true);

  if (magicLE === 0x0a0d0d0a) {
    return parsePcapng(bytes, view);
  }
  return parseClassicPcap(bytes, view);
}

function parseClassicPcap(bytes, view) {
  const mLE = view.getUint32(0, true);
  let le = true;
  let nano = false;
  if (mLE === 0xa1b2c3d4) {
    le = true; nano = false;
  } else if (mLE === 0xd4c3b2a1) {
    le = false; nano = false;
  } else if (mLE === 0xa1b23c4d) {
    le = true; nano = true;
  } else if (mLE === 0x4d3cb2a1) {
    le = false; nano = true;
  } else {
    throw new Error(`Unsupported capture magic 0x${mLE.toString(16).padStart(8, '0')}`);
  }

  const linkType = view.getUint32(20, le);
  const packets = [];
  let off = 24;
  let firstTs = null;
  let frameNo = 0;

  while (off + 16 <= bytes.length) {
    const tsSec = view.getUint32(off, le);
    const tsFrac = view.getUint32(off + 4, le);
    const inclLen = view.getUint32(off + 8, le);
    off += 16;
    if (inclLen === 0 || off + inclLen > bytes.length) break;

    frameNo += 1;
    const absTs = tsSec + tsFrac / (nano ? 1e9 : 1e6);
    if (firstTs === null) firstTs = absTs;
    packets.push({
      frameNo,
      tsRel: Math.max(0, absTs - firstTs),
      linkType,
      data: bytes.subarray(off, off + inclLen),
    });
    off += inclLen;
  }
  return { format: 'pcap', linkType, packets, tlsKeyLogs: [] };
}

function parsePcapng(bytes, view) {
  const packets = [];
  const interfaces = [];
  const tlsKeyLogs = [];
  const textDecoder = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { fatal: false }) : null;
  let off = 0;
  let le = true;
  let firstTs = null;
  let frameNo = 0;

  while (off + 12 <= bytes.length) {
    const blockType = view.getUint32(off, le);
    if (blockType === 0x0a0d0d0a && off + 12 <= bytes.length) {
      // Section Header Block byte-order magic sits at +8
      const bomLE = view.getUint32(off + 8, true);
      le = bomLE === 0x1a2b3c4d;
    }

    const blockLen = view.getUint32(off + 4, le);
    if (blockLen < 12 || off + blockLen > bytes.length) break;

    if (blockType === 0x0a0d0d0a) {
      // New section resets interface list
      interfaces.length = 0;
    } else if (blockType === 0x00000001 && blockLen >= 20) {
      // Interface Description Block
      const linkType = view.getUint16(off + 8, le);
      let tsUnit = 1e-6; // Default 10^-6 s
      let optOff = off + 16;
      const optEnd = off + blockLen - 4;
      while (optOff + 4 <= optEnd) {
        const optCode = view.getUint16(optOff, le);
        const optLen = view.getUint16(optOff + 2, le);
        optOff += 4;
        if (optCode === 0) break;
        if (optCode === 9 && optLen >= 1 && optOff + optLen <= optEnd) {
          const val = bytes[optOff];
          tsUnit = (val & 0x80) ? Math.pow(2, -(val & 0x7f)) : Math.pow(10, -(val & 0x7f));
        }
        const padded = (optLen + 3) & ~3;
        optOff += padded;
      }
      interfaces.push({ linkType, tsUnit });
    } else if (blockType === 0x00000006 && blockLen >= 32) {
      // Enhanced Packet Block
      const ifaceId = view.getUint32(off + 8, le);
      const tsHigh = view.getUint32(off + 12, le);
      const tsLow = view.getUint32(off + 16, le);
      const capLen = view.getUint32(off + 20, le);
      const pktStart = off + 28;
      if (pktStart + capLen <= off + blockLen - 4) {
        frameNo += 1;
        const iface = interfaces[ifaceId] || { linkType: 1, tsUnit: 1e-6 };
        const ticks = tsHigh * 4294967296 + tsLow;
        const absTs = ticks * iface.tsUnit;
        if (firstTs === null) firstTs = absTs;
        packets.push({
          frameNo,
          tsRel: Math.max(0, absTs - firstTs),
          linkType: iface.linkType,
          data: bytes.subarray(pktStart, pktStart + capLen),
        });
      }
    } else if (blockType === 0x00000003 && blockLen >= 16) {
      // Simple Packet Block
      const iface = interfaces[0] || { linkType: 1, tsUnit: 1e-6 };
      const capLen = Math.min(view.getUint32(off + 8, le), blockLen - 16);
      frameNo += 1;
      packets.push({
        frameNo,
        tsRel: 0,
        linkType: iface.linkType,
        data: bytes.subarray(off + 12, off + 12 + capLen),
      });
    } else if (blockType === 0x0000000a && blockLen >= 20) {
      // Decryption Secrets Block (DSB): 0x544c534b = "TLSK" (TLS Key Log)
      const secretsType = view.getUint32(off + 8, le);
      const secretsLen = view.getUint32(off + 12, le);
      const dataStart = off + 16;
      if (secretsType === 0x544c534b && secretsLen > 0 && dataStart + secretsLen <= off + blockLen - 4) {
        const raw = bytes.subarray(dataStart, dataStart + secretsLen);
        const text = textDecoder
          ? textDecoder.decode(raw)
          : String.fromCharCode(...raw);
        if (text.trim()) tlsKeyLogs.push(text);
      }
    }

    off += blockLen;
  }
  return { format: 'pcapng', linkType: interfaces[0]?.linkType ?? 1, packets, tlsKeyLogs };
}
