/**
 * Builds Wireshark-style protocol stack tree nodes (Frame, Link Layer,
 * IPv4/IPv6, TCP/UDP, and optional TLS Record Layer) from raw capture packets.
 *
 * All lower-layer nodes default to collapsed (`open: false`) so the inspector
 * stays focused on the V2G/TLS payload while keeping every layer one click away.
 */

import { bytesToHex } from './slacDecoder.js';

function u16(b, o) {
  return (b[o] << 8) | b[o + 1];
}

function u32(b, o) {
  return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
}

function macColon(bytes, off) {
  return bytesToHex(bytes.subarray(off, off + 6), ':');
}

function formatIpv6(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(u16(bytes, i).toString(16));
  }
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== '0') { i += 1; continue; }
    let j = i;
    while (j < 8 && groups[j] === '0') j += 1;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (bestStart === -1) return groups.join(':');
  return `${groups.slice(0, bestStart).join(':')}::${groups.slice(bestStart + bestLen).join(':')}`;
}

const ETH_TYPE_NAMES = {
  0x0800: 'IPv4',
  0x0806: 'ARP',
  0x8100: '802.1Q VLAN',
  0x86dd: 'IPv6',
  0x88a8: '802.1ad QinQ',
  0x88e1: 'HomePlug AV / SLAC',
};

const IP_PROTO_NAMES = {
  6: 'TCP',
  17: 'UDP',
  58: 'ICMPv6',
};

const ENCAP_NAMES = {
  0: 'Null/Loopback',
  1: 'Ethernet',
  12: 'Raw IP',
  101: 'Raw IP',
  108: 'Loop',
  113: 'Linux cooked capture v1',
  276: 'Linux cooked capture v2',
};

function parseTcpFlags(flags) {
  const names = [];
  if (flags & 0x80) names.push('CWR');
  if (flags & 0x40) names.push('ECE');
  if (flags & 0x20) names.push('URG');
  if (flags & 0x10) names.push('ACK');
  if (flags & 0x08) names.push('PSH');
  if (flags & 0x04) names.push('RST');
  if (flags & 0x02) names.push('SYN');
  if (flags & 0x01) names.push('FIN');
  return names;
}

function parseTcpOptions(optBytes) {
  const items = [];
  let off = 0;
  while (off < optBytes.length) {
    const kind = optBytes[off];
    if (kind === 0) break;
    if (kind === 1) {
      items.push({ name: 'TCP Option - No-Operation (NOP)', value: 'Kind: 1' });
      off += 1;
      continue;
    }
    if (off + 1 >= optBytes.length) break;
    const len = optBytes[off + 1];
    if (len < 2 || off + len > optBytes.length) break;
    const val = optBytes.subarray(off + 2, off + len);
    if (kind === 2 && val.length === 2) {
      items.push({ name: 'TCP Option - MSS', value: `${u16(val, 0)}` });
    } else if (kind === 3 && val.length === 1) {
      items.push({ name: 'TCP Option - Window scale', value: `${val[0]}` });
    } else if (kind === 4) {
      items.push({ name: 'TCP Option - SACK permitted', value: 'true' });
    } else if (kind === 8 && val.length === 8) {
      items.push({ name: 'TCP Option - Timestamps', value: `TSval=${u32(val, 0)}, TSecr=${u32(val, 4)}` });
    } else {
      items.push({ name: `TCP Option - Kind ${kind}`, value: `${len} bytes` });
    }
    off += len;
  }
  return items;
}

/**
 * Build Wireshark-like Frame / L2 / L3 / L4 (/ TLS Record) stack nodes for a message.
 */
export function buildPacketLayerNodes(pkt, tlsLayer = null) {
  if (!pkt || !pkt.data) return [];
  const data = pkt.data;
  const nodes = [];
  const encapName = ENCAP_NAMES[pkt.linkType] || `LinkType ${pkt.linkType}`;

  // 1. Frame summary layer
  nodes.push({
    name: `Frame ${pkt.frameNo}: Packet, ${data.length} bytes on wire (${data.length * 8} bits), ${data.length} bytes captured (${data.length * 8} bits)`,
    open: false,
    children: [
      { name: 'Frame Number', value: String(pkt.frameNo) },
      { name: 'Frame Length', value: `${data.length} bytes (${data.length * 8} bits)` },
      { name: 'Capture Length', value: `${data.length} bytes (${data.length * 8} bits)` },
      { name: 'Time since first frame', value: `${pkt.tsRel.toFixed(6)} seconds` },
      { name: 'Encapsulation type', value: `${encapName} (${pkt.linkType})` },
    ],
  });

  // 2. Link layer
  let l3Offset = -1;
  let ethType = 0;
  if ((pkt.linkType === 0 || pkt.linkType === 108) && data.length >= 5) {
    const family = pkt.linkType === 0
      ? (data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24))
      : u32(data, 0);
    const ver = data[4] >> 4;
    const famLabel = ver === 6 ? `IPv6 (${family})` : ver === 4 ? `IPv4 (${family})` : String(family);
    nodes.push({
      name: 'Null/Loopback',
      open: false,
      children: [{ name: 'Family', value: famLabel }],
    });
    ethType = ver === 6 ? 0x86dd : ver === 4 ? 0x0800 : 0;
    l3Offset = 4;
  } else if (pkt.linkType === 1 && data.length >= 14) {
    const dstMac = macColon(data, 0);
    const srcMac = macColon(data, 6);
    ethType = u16(data, 12);
    const children = [
      { name: 'Destination', value: dstMac },
      { name: 'Source', value: srcMac },
      { name: 'Type', value: `${ETH_TYPE_NAMES[ethType] || 'Unknown'} (0x${ethType.toString(16).padStart(4, '0')})` },
    ];
    l3Offset = 14;
    while ((ethType === 0x8100 || ethType === 0x88a8) && l3Offset + 4 <= data.length) {
      const tci = u16(data, l3Offset);
      const nextEt = u16(data, l3Offset + 2);
      children.push({
        name: '802.1Q Virtual LAN',
        value: `ID=${tci & 0x0fff}, Priority=${(tci >> 13) & 0x07}, Type=0x${nextEt.toString(16).padStart(4, '0')}`,
      });
      ethType = nextEt;
      l3Offset += 4;
    }
    nodes.push({
      name: `Ethernet II, Src: ${srcMac}, Dst: ${dstMac}`,
      open: false,
      children,
    });
  } else if (pkt.linkType === 113 && data.length >= 16) {
    const srcMac = macColon(data, 6);
    ethType = u16(data, 14);
    nodes.push({
      name: `Linux cooked capture v1, Src: ${srcMac}`,
      open: false,
      children: [
        { name: 'Link-layer address', value: srcMac },
        { name: 'Protocol', value: `${ETH_TYPE_NAMES[ethType] || 'Unknown'} (0x${ethType.toString(16).padStart(4, '0')})` },
      ],
    });
    l3Offset = 16;
  } else if (pkt.linkType === 276 && data.length >= 20) {
    const srcMac = macColon(data, 12);
    ethType = u16(data, 0);
    nodes.push({
      name: `Linux cooked capture v2, Src: ${srcMac}`,
      open: false,
      children: [
        { name: 'Link-layer address', value: srcMac },
        { name: 'Protocol', value: `${ETH_TYPE_NAMES[ethType] || 'Unknown'} (0x${ethType.toString(16).padStart(4, '0')})` },
      ],
    });
    l3Offset = 20;
  } else if ((pkt.linkType === 101 || pkt.linkType === 12) && data.length >= 1) {
    const ver = data[0] >> 4;
    ethType = ver === 6 ? 0x86dd : ver === 4 ? 0x0800 : 0;
    l3Offset = 0;
  }

  // 3. Network layer (IPv4 / IPv6)
  let l4Offset = -1;
  let l4End = data.length;
  let proto = 0;

  if (l3Offset >= 0 && ethType === 0x86dd && l3Offset + 40 <= data.length) {
    const ip = data.subarray(l3Offset);
    const vtcfl = u32(ip, 0);
    const tc = (vtcfl >> 20) & 0xff;
    const flowLabel = vtcfl & 0xfffff;
    const payloadLen = u16(ip, 4);
    let nextHdr = ip[6];
    const hopLimit = ip[7];
    const srcIp = formatIpv6(ip.subarray(8, 24));
    const dstIp = formatIpv6(ip.subarray(24, 40));

    let extOff = 40;
    const extHdrs = new Set([0, 43, 44, 51, 50, 60]);
    const end = payloadLen === 0 ? ip.length : Math.min(ip.length, 40 + payloadLen);
    while (extHdrs.has(nextHdr) && extOff + 8 <= end) {
      const hNext = ip[extOff];
      const hLen = nextHdr === 44 ? 8 : (ip[extOff + 1] + 1) * 8;
      nextHdr = hNext;
      extOff += hLen;
    }

    nodes.push({
      name: `Internet Protocol Version 6, Src: ${srcIp}, Dst: ${dstIp}`,
      open: false,
      children: [
        { name: 'Version', value: '6' },
        { name: 'Traffic Class', value: `0x${tc.toString(16).padStart(2, '0')}` },
        { name: 'Flow Label', value: `0x${flowLabel.toString(16).padStart(5, '0')}` },
        { name: 'Payload Length', value: String(payloadLen) },
        { name: 'Next Header', value: `${IP_PROTO_NAMES[nextHdr] || 'Unknown'} (${nextHdr})` },
        { name: 'Hop Limit', value: String(hopLimit) },
        { name: 'Source Address', value: srcIp },
        { name: 'Destination Address', value: dstIp },
      ],
    });
    proto = nextHdr;
    l4Offset = l3Offset + extOff;
    l4End = l3Offset + end;
  } else if (l3Offset >= 0 && ethType === 0x0800 && l3Offset + 20 <= data.length) {
    const ip = data.subarray(l3Offset);
    const ihl = (ip[0] & 0x0f) * 4;
    const dscp = ip[1];
    const totLen = u16(ip, 2) || ip.length;
    const id = u16(ip, 4);
    const flagsFrag = u16(ip, 6);
    const ttl = ip[8];
    proto = ip[9];
    const checksum = u16(ip, 10);
    const srcIp = `${ip[12]}.${ip[13]}.${ip[14]}.${ip[15]}`;
    const dstIp = `${ip[16]}.${ip[17]}.${ip[18]}.${ip[19]}`;
    nodes.push({
      name: `Internet Protocol Version 4, Src: ${srcIp}, Dst: ${dstIp}`,
      open: false,
      children: [
        { name: 'Version', value: '4' },
        { name: 'Header Length', value: `${ihl} bytes (${ip[0] & 0x0f})` },
        { name: 'Differentiated Services', value: `0x${dscp.toString(16).padStart(2, '0')}` },
        { name: 'Total Length', value: String(totLen) },
        { name: 'Identification', value: `0x${id.toString(16).padStart(4, '0')} (${id})` },
        { name: 'Flags / Fragment Offset', value: `0x${flagsFrag.toString(16).padStart(4, '0')}` },
        { name: 'Time to Live', value: String(ttl) },
        { name: 'Protocol', value: `${IP_PROTO_NAMES[proto] || 'Unknown'} (${proto})` },
        { name: 'Header Checksum', value: `0x${checksum.toString(16).padStart(4, '0')}` },
        { name: 'Source Address', value: srcIp },
        { name: 'Destination Address', value: dstIp },
      ],
    });
    l4Offset = l3Offset + ihl;
    l4End = Math.min(data.length, l3Offset + totLen);
  }

  // 4. Transport layer (TCP / UDP)
  if (l4Offset >= 0 && proto === 6 && l4Offset + 20 <= l4End) {
    const tcp = data.subarray(l4Offset, l4End);
    const sport = u16(tcp, 0);
    const dport = u16(tcp, 2);
    const seq = u32(tcp, 4);
    const ack = u32(tcp, 8);
    const hdrLen = (tcp[12] >> 4) * 4;
    const flags = tcp[13];
    const flagNames = parseTcpFlags(flags);
    const win = u16(tcp, 14);
    const checksum = u16(tcp, 16);
    const urgent = u16(tcp, 18);
    const payloadLen = Math.max(0, tcp.length - hdrLen);
    const children = [
      { name: 'Source Port', value: String(sport) },
      { name: 'Destination Port', value: String(dport) },
      { name: 'Sequence Number (raw)', value: String(seq) },
      { name: 'Acknowledgment Number (raw)', value: String(ack) },
      { name: 'Header Length', value: `${hdrLen} bytes (${tcp[12] >> 4})` },
      { name: 'Flags', value: `0x${flags.toString(16).padStart(3, '0')} (${flagNames.join(', ') || 'None'})` },
      { name: 'Window', value: String(win) },
      { name: 'Checksum', value: `0x${checksum.toString(16).padStart(4, '0')}` },
      { name: 'Urgent Pointer', value: String(urgent) },
    ];
    if (hdrLen > 20 && hdrLen <= tcp.length) {
      const optItems = parseTcpOptions(tcp.subarray(20, hdrLen));
      if (optItems.length) {
        children.push({ name: `Options (${hdrLen - 20} bytes)`, open: false, children: optItems });
      }
    }
    children.push({ name: 'TCP Payload', value: `${payloadLen} bytes` });

    nodes.push({
      name: `Transmission Control Protocol, Src Port: ${sport}, Dst Port: ${dport}, Seq: ${seq}, Ack: ${ack}, Len: ${payloadLen}`,
      open: false,
      children,
    });
  } else if (l4Offset >= 0 && proto === 17 && l4Offset + 8 <= l4End) {
    const udp = data.subarray(l4Offset, l4End);
    const sport = u16(udp, 0);
    const dport = u16(udp, 2);
    const len = u16(udp, 4);
    const checksum = u16(udp, 6);
    const payloadLen = Math.max(0, len - 8);
    nodes.push({
      name: `User Datagram Protocol, Src Port: ${sport}, Dst Port: ${dport}`,
      open: false,
      children: [
        { name: 'Source Port', value: String(sport) },
        { name: 'Destination Port', value: String(dport) },
        { name: 'Length', value: String(len) },
        { name: 'Checksum', value: `0x${checksum.toString(16).padStart(4, '0')}` },
        { name: 'UDP Payload', value: `${payloadLen} bytes` },
      ],
    });
  }

  // 5. Optional TLS Record Layer wrapper (for V2GTP messages decrypted from TLS)
  if (tlsLayer) {
    nodes.push({
      name: 'Transport Layer Security',
      open: false,
      children: [
        {
          name: `${tlsLayer.version} Record Layer: Application Data Protocol: V2G Transfer Protocol`,
          children: [
            { name: 'Opaque Type', value: 'Application Data (23)' },
            { name: 'Record Version', value: `0x${tlsLayer.legacyVersion.toString(16).padStart(4, '0')}` },
            { name: 'Length', value: String(tlsLayer.length) },
            { name: 'Sequence Number', value: String(tlsLayer.seq) },
            { name: 'Cipher Suite', value: tlsLayer.cipherName },
          ],
        },
      ],
    });
  }

  return nodes;
}
