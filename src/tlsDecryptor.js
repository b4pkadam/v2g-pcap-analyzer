/**
 * Pure-browser TLS 1.2 / TLS 1.3 handshake inspector and record decryptor
 * using Web Crypto (crypto.subtle) with zero external dependencies.
 *
 * Produces Wireshark-grade Parameter Tree Hierarchies with byte-range highlighting
 * for ClientHello, ServerHello, EncryptedExtensions, CertificateRequest, Certificate
 * (with X.509 ASN.1 DER parsing), CertificateVerify, Finished, NewSessionTicket,
 * ChangeCipherSpec, and Alert records.
 */

import { bytesToHex, formatHexDump } from './slacDecoder.js';
import {
  TLS_CIPHER_SUITES,
  TLS_VERSION_LABELS,
  TLS_HANDSHAKE_NAMES,
  TLS_ALERT_DESCRIPTIONS,
  TLS_EXTENSION_NAMES,
  TLS_NAMED_GROUPS,
  TLS_SIGNATURE_ALGORITHMS,
  TLS_EC_POINT_FORMATS,
  TLS_PSK_MODES,
  TLS_COMPRESSION_METHODS,
  hexId,
} from './tlsTables.js';
import { parseX509Certificate } from './x509Parser.js';

export { TLS_CIPHER_SUITES };

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function u16(b, o) {
  return (b[o] << 8) | b[o + 1];
}

function u24(b, o) {
  return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
}

function u32(b, o) {
  return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
}

function u64BE(n) {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

function previewHex(bytes, maxBytes = 32) {
  if (!bytes.length) return '(empty)';
  if (bytes.length <= maxBytes) return bytesToHex(bytes);
  return `${bytesToHex(bytes.subarray(0, maxBytes))}… (${bytes.length} B total)`;
}

function findOwnerSegment(stream, byteOffset) {
  let owner = stream.segments[0] || {
    frameNo: 0,
    tsRel: 0,
    sport: 0,
    dport: 0,
    srcIp: '',
    dstIp: '',
  };
  for (const s of stream.segments) {
    if (byteOffset >= s.startByte && byteOffset < s.startByte + s.len) {
      owner = s;
      break;
    }
  }
  return owner;
}

function parseTlsRecordsFromStream(stream) {
  const records = [];
  const buf = stream.buf;
  const len = stream.bufLen || buf.length;
  let off = 0;

  while (off + 5 <= len) {
    const ct = buf[off];
    const verMajor = buf[off + 1];
    const verMinor = buf[off + 2];
    const recLen = u16(buf, off + 3);
    const validCt = ct >= 0x14 && ct <= 0x17;
    const validVer = verMajor === 0x03 && verMinor <= 0x04;
    if (!validCt || !validVer || recLen > 18432) {
      off += 1;
      continue;
    }
    if (off + 5 + recLen > len) break;

    const owner = findOwnerSegment(stream, off);
    records.push({
      contentType: ct,
      legacyVersion: (verMajor << 8) | verMinor,
      length: recLen,
      header: buf.subarray(off, off + 5),
      body: buf.subarray(off + 5, off + 5 + recLen),
      fullBytes: buf.subarray(off, off + 5 + recLen),
      frameNo: owner.frameNo,
      tsRel: owner.tsRel,
      sport: owner.sport,
      dport: owner.dport,
      srcIp: owner.srcIp,
      dstIp: owner.dstIp,
    });
    off += 5 + recLen;
  }
  return records;
}

// ── Rich TLS Extension & Handshake Tree Builders ──────────────────────────────

function parseTlsExtensionsDetailed(extBytes, baseOff = 0, context = 'client_hello') {
  const summary = {
    sni: '',
    supportedVersions: [],
    alpn: [],
    encryptThenMac: false,
    extendedMasterSecret: false,
    keyShareGroups: [],
    signatureAlgorithms: [],
  };
  const nodes = [];
  let off = 0;

  while (off + 4 <= extBytes.length) {
    const extStart = off;
    const extType = u16(extBytes, off);
    const extLen = u16(extBytes, off + 2);
    off += 4;
    if (off + extLen > extBytes.length) break;
    const data = extBytes.subarray(off, off + extLen);
    const dataStart = baseOff + off;
    const extName = TLS_EXTENSION_NAMES[extType] || `unknown_${hexId(extType)}`;
    const children = [
      { name: 'Type', value: `${extName} (${hexId(extType)})`, byte_range: [baseOff + extStart, baseOff + extStart + 2] },
      { name: 'Length', value: String(extLen), byte_range: [baseOff + extStart + 2, baseOff + extStart + 4] },
    ];

    if (extType === 0x0000 && extLen >= 5) {
      // server_name
      const listLen = u16(data, 0);
      let p = 2;
      while (p + 3 <= Math.min(2 + listLen, data.length)) {
        const nameType = data[p];
        const nameLen = u16(data, p + 1);
        p += 3;
        if (p + nameLen > data.length) break;
        if (nameType === 0x00) {
          const host = TEXT_DECODER.decode(data.subarray(p, p + nameLen));
          summary.sni = host;
          children.push({ name: 'ServerName', value: host, byte_range: [dataStart + p, dataStart + p + nameLen] });
        }
        p += nameLen;
      }
    } else if (extType === 0x000b && extLen >= 1) {
      // ec_point_formats
      const listLen = data[0];
      const fmtNodes = [];
      for (let p = 1; p < Math.min(1 + listLen, data.length); p += 1) {
        const id = data[p];
        fmtNodes.push({
          name: 'ECPointFormat',
          value: `${TLS_EC_POINT_FORMATS[id] || `unknown`} (${id})`,
          byte_range: [dataStart + p, dataStart + p + 1],
        });
      }
      children.push({ name: `ECPointFormats (${fmtNodes.length})`, byte_range: [dataStart, dataStart + extLen], children: fmtNodes });
    } else if (extType === 0x000a && extLen >= 2) {
      // supported_groups
      const listLen = u16(data, 0);
      const grpNodes = [];
      for (let p = 2; p + 2 <= Math.min(2 + listLen, data.length); p += 2) {
        const gid = u16(data, p);
        grpNodes.push({
          name: 'SupportedGroup',
          value: `${TLS_NAMED_GROUPS[gid] || 'unknown'} (${hexId(gid)})`,
          byte_range: [dataStart + p, dataStart + p + 2],
        });
      }
      children.push({ name: `SupportedGroups (${grpNodes.length})`, byte_range: [dataStart, dataStart + extLen], children: grpNodes });
    } else if (extType === 0x000d && extLen >= 2) {
      // signature_algorithms
      const listLen = u16(data, 0);
      const algNodes = [];
      for (let p = 2; p + 2 <= Math.min(2 + listLen, data.length); p += 2) {
        const aid = u16(data, p);
        const aName = TLS_SIGNATURE_ALGORITHMS[aid] || `unknown`;
        summary.signatureAlgorithms.push(`${aName} (${hexId(aid)})`);
        algNodes.push({
          name: 'SignatureAlgorithm',
          value: `${aName} (${hexId(aid)})`,
          byte_range: [dataStart + p, dataStart + p + 2],
        });
      }
      children.push({ name: `SignatureAlgorithms (${algNodes.length})`, byte_range: [dataStart, dataStart + extLen], children: algNodes });
    } else if (extType === 0x0010 && extLen >= 3) {
      // ALPN
      const listLen = u16(data, 0);
      let p = 2;
      while (p < Math.min(2 + listLen, data.length)) {
        const nLen = data[p++];
        if (p + nLen > data.length) break;
        const proto = TEXT_DECODER.decode(data.subarray(p, p + nLen));
        summary.alpn.push(proto);
        children.push({ name: 'ALPNProtocol', value: proto, byte_range: [dataStart + p, dataStart + p + nLen] });
        p += nLen;
      }
    } else if (extType === 0x0016) {
      summary.encryptThenMac = true;
    } else if (extType === 0x0017) {
      summary.extendedMasterSecret = true;
    } else if (extType === 0x002b) {
      // supported_versions
      if (extLen === 2) {
        const ver = u16(data, 0);
        summary.supportedVersions.push(ver);
        children.push({
          name: 'SelectedVersion',
          value: `${TLS_VERSION_LABELS[ver] || hexId(ver)} (${hexId(ver)})`,
          byte_range: [dataStart, dataStart + 2],
        });
      } else if (extLen >= 3) {
        const listLen = data[0];
        const verNodes = [];
        for (let p = 1; p + 2 <= Math.min(1 + listLen, data.length); p += 2) {
          const ver = u16(data, p);
          summary.supportedVersions.push(ver);
          verNodes.push({
            name: 'SupportedVersion',
            value: `${TLS_VERSION_LABELS[ver] || hexId(ver)} (${hexId(ver)})`,
            byte_range: [dataStart + p, dataStart + p + 2],
          });
        }
        children.push({ name: `SupportedVersions (${verNodes.length})`, byte_range: [dataStart, dataStart + extLen], children: verNodes });
      }
    } else if (extType === 0x002d && extLen >= 1) {
      // psk_key_exchange_modes
      const listLen = data[0];
      const modeNodes = [];
      for (let p = 1; p < Math.min(1 + listLen, data.length); p += 1) {
        const mid = data[p];
        modeNodes.push({
          name: 'PSKKeyExchangeMode',
          value: `${TLS_PSK_MODES[mid] || 'unknown'} (${mid})`,
          byte_range: [dataStart + p, dataStart + p + 1],
        });
      }
      children.push({ name: `PSKKeyExchangeModes (${modeNodes.length})`, byte_range: [dataStart, dataStart + extLen], children: modeNodes });
    } else if (extType === 0x0033 && extLen >= 4) {
      // key_share
      const parseEntry = (p) => {
        const gid = u16(data, p);
        const kLen = u16(data, p + 2);
        const gName = TLS_NAMED_GROUPS[gid] || 'unknown';
        const kStart = p + 4;
        const kEnd = Math.min(kStart + kLen, data.length);
        summary.keyShareGroups.push(`${gName} (${hexId(gid)})`);
        return {
          next: kEnd,
          node: {
            name: `KeyShareEntry: ${gName}`,
            byte_range: [dataStart + p, dataStart + kEnd],
            children: [
              { name: 'Group', value: `${gName} (${hexId(gid)})`, byte_range: [dataStart + p, dataStart + p + 2] },
              { name: 'KeyExchangeLength', value: String(kLen), byte_range: [dataStart + p + 2, dataStart + p + 4] },
              { name: 'KeyExchange', value: previewHex(data.subarray(kStart, kEnd), 24), byte_range: [dataStart + kStart, dataStart + kEnd] },
            ],
          },
        };
      };

      if (context === 'server_hello') {
        const entry = parseEntry(0);
        children.push(entry.node);
      } else {
        const listLen = u16(data, 0);
        const endPos = Math.min(2 + listLen, data.length);
        const entries = [];
        let p = 2;
        while (p + 4 <= endPos) {
          const entry = parseEntry(p);
          entries.push(entry.node);
          p = entry.next;
        }
        children.push({ name: `KeyShareEntries (${entries.length})`, byte_range: [dataStart, dataStart + extLen], children: entries });
      }
    } else if (extLen > 0) {
      children.push({ name: 'Data', value: previewHex(data, 32), byte_range: [dataStart, dataStart + extLen] });
    }

    nodes.push({
      name: `Extension: ${extName} (len=${extLen})`,
      byte_range: [baseOff + extStart, baseOff + off + extLen],
      children,
    });
    off += extLen;
  }

  return { summary, nodes };
}

function parseClientHelloDetailed(body, bodyOffset = 9) {
  if (body.length < 38) return null;
  const legacyVersion = u16(body, 0);
  const random = body.subarray(2, 34);
  const randomHex = bytesToHex(random).toLowerCase();
  const children = [
    { name: 'HandshakeType', value: 'Client Hello (1)', byte_range: [bodyOffset - 4, bodyOffset - 3] },
    { name: 'Length', value: `${body.length} bytes`, byte_range: [bodyOffset - 3, bodyOffset] },
    { name: 'Version', value: `${TLS_VERSION_LABELS[legacyVersion] || hexId(legacyVersion)} (${hexId(legacyVersion)})`, byte_range: [bodyOffset, bodyOffset + 2] },
    { name: 'Random', value: randomHex, byte_range: [bodyOffset + 2, bodyOffset + 34] },
  ];

  let off = 34;
  const sidLen = body[off];
  children.push({ name: 'SessionIDLength', value: String(sidLen), byte_range: [bodyOffset + off, bodyOffset + off + 1] });
  off += 1;
  if (off + sidLen + 2 > body.length) return null;
  if (sidLen > 0) {
    children.push({ name: 'SessionID', value: bytesToHex(body.subarray(off, off + sidLen)), byte_range: [bodyOffset + off, bodyOffset + off + sidLen] });
  }
  off += sidLen;

  const csLen = u16(body, off);
  children.push({ name: 'CipherSuitesLength', value: String(csLen), byte_range: [bodyOffset + off, bodyOffset + off + 2] });
  off += 2;
  if (off + csLen + 1 > body.length) return null;

  const cipherSuites = [];
  const csNodes = [];
  for (let i = 0; i + 1 < csLen; i += 2) {
    const csId = u16(body, off + i);
    cipherSuites.push(csId);
    const csName = TLS_CIPHER_SUITES[csId]?.name || 'unknown';
    csNodes.push({
      name: 'CipherSuite',
      value: `${csName} (${hexId(csId)})`,
      byte_range: [bodyOffset + off + i, bodyOffset + off + i + 2],
    });
  }
  children.push({
    name: `CipherSuites (${csNodes.length} suites)`,
    byte_range: [bodyOffset + off, bodyOffset + off + csLen],
    children: csNodes,
  });
  off += csLen;

  const compLen = body[off];
  children.push({ name: 'CompressionMethodsLength', value: String(compLen), byte_range: [bodyOffset + off, bodyOffset + off + 1] });
  off += 1;
  if (off + compLen > body.length) return null;
  const compNodes = [];
  for (let i = 0; i < compLen; i += 1) {
    const cid = body[off + i];
    compNodes.push({
      name: 'CompressionMethod',
      value: `${TLS_COMPRESSION_METHODS[cid] || 'unknown'} (${cid})`,
      byte_range: [bodyOffset + off + i, bodyOffset + off + i + 1],
    });
  }
  children.push({
    name: `CompressionMethods (${compNodes.length} method${compNodes.length === 1 ? '' : 's'})`,
    byte_range: [bodyOffset + off, bodyOffset + off + compLen],
    children: compNodes,
  });
  off += compLen;

  let exts = { sni: '', supportedVersions: [], alpn: [], encryptThenMac: false, extendedMasterSecret: false, keyShareGroups: [], signatureAlgorithms: [] };
  if (off + 2 <= body.length) {
    const extTotal = u16(body, off);
    children.push({ name: 'ExtensionsLength', value: String(extTotal), byte_range: [bodyOffset + off, bodyOffset + off + 2] });
    off += 2;
    if (off + extTotal <= body.length) {
      const parsedExts = parseTlsExtensionsDetailed(body.subarray(off, off + extTotal), bodyOffset + off, 'client_hello');
      exts = parsedExts.summary;
      if (parsedExts.nodes.length) {
        children.push({
          name: `Extensions (${parsedExts.nodes.length})`,
          byte_range: [bodyOffset + off, bodyOffset + off + extTotal],
          children: parsedExts.nodes,
        });
      }
    }
  }

  return { legacyVersion, random, randomHex, cipherSuites, exts, treeChildren: children };
}

function parseServerHelloDetailed(body, bodyOffset = 9) {
  if (body.length < 38) return null;
  const legacyVersion = u16(body, 0);
  const random = body.subarray(2, 34);
  const randomHex = bytesToHex(random).toLowerCase();
  const children = [
    { name: 'HandshakeType', value: 'Server Hello (2)', byte_range: [bodyOffset - 4, bodyOffset - 3] },
    { name: 'Length', value: `${body.length} bytes`, byte_range: [bodyOffset - 3, bodyOffset] },
    { name: 'Version', value: `${TLS_VERSION_LABELS[legacyVersion] || hexId(legacyVersion)} (${hexId(legacyVersion)})`, byte_range: [bodyOffset, bodyOffset + 2] },
    { name: 'Random', value: randomHex, byte_range: [bodyOffset + 2, bodyOffset + 34] },
  ];

  let off = 34;
  const sidLen = body[off];
  children.push({ name: 'SessionIDLength', value: String(sidLen), byte_range: [bodyOffset + off, bodyOffset + off + 1] });
  off += 1;
  if (off + sidLen + 3 > body.length) return null;
  if (sidLen > 0) {
    children.push({ name: 'SessionID', value: bytesToHex(body.subarray(off, off + sidLen)), byte_range: [bodyOffset + off, bodyOffset + off + sidLen] });
  }
  off += sidLen;

  const cipherSuite = u16(body, off);
  const csName = TLS_CIPHER_SUITES[cipherSuite]?.name || 'unknown';
  children.push({ name: 'CipherSuite', value: `${csName} (${hexId(cipherSuite)})`, byte_range: [bodyOffset + off, bodyOffset + off + 2] });
  off += 2;

  const comp = body[off];
  children.push({ name: 'CompressionMethod', value: `${TLS_COMPRESSION_METHODS[comp] || 'unknown'} (${comp})`, byte_range: [bodyOffset + off, bodyOffset + off + 1] });
  off += 1;

  let exts = { sni: '', supportedVersions: [], alpn: [], encryptThenMac: false, extendedMasterSecret: false, keyShareGroups: [], signatureAlgorithms: [] };
  if (off + 2 <= body.length) {
    const extTotal = u16(body, off);
    children.push({ name: 'ExtensionsLength', value: String(extTotal), byte_range: [bodyOffset + off, bodyOffset + off + 2] });
    off += 2;
    if (off + extTotal <= body.length) {
      const parsedExts = parseTlsExtensionsDetailed(body.subarray(off, off + extTotal), bodyOffset + off, 'server_hello');
      exts = parsedExts.summary;
      if (parsedExts.nodes.length) {
        children.push({
          name: `Extensions (${parsedExts.nodes.length})`,
          byte_range: [bodyOffset + off, bodyOffset + off + extTotal],
          children: parsedExts.nodes,
        });
      }
    }
  }

  const negotiatedVersion = exts.supportedVersions.length ? exts.supportedVersions[0] : legacyVersion;
  return { legacyVersion, negotiatedVersion, random, randomHex, cipherSuite, exts, treeChildren: children };
}

function buildDecryptedHandshakeDetails(hsType, hsBody, isTls13, baseOff = 4) {
  const hsName = TLS_HANDSHAKE_NAMES[hsType] || `Handshake_${hexId(hsType, 2)}`;
  const versionStr = isTls13 ? 'TLS 1.3' : 'TLS 1.2';
  const params = {
    TLS_Version: versionStr,
    HandshakeType: `${hsName} (${hsType})`,
    Length: `${hsBody.length} bytes`,
  };
  const treeChildren = [
    { name: 'HandshakeType', value: `${hsName} (${hsType})`, byte_range: [0, 1] },
    { name: 'Length', value: `${hsBody.length} bytes`, byte_range: [1, 4] },
  ];
  let desc = `Decrypted ${versionStr} ${hsName} (${hsBody.length} B).`;

  if (hsType === 0x08 && hsBody.length >= 2) {
    // EncryptedExtensions (TLS 1.3)
    const extTotal = u16(hsBody, 0);
    params.ExtensionsLength = String(extTotal);
    treeChildren.push({ name: 'ExtensionsLength', value: String(extTotal), byte_range: [baseOff, baseOff + 2] });
    if (extTotal > 0 && 2 + extTotal <= hsBody.length) {
      const { summary, nodes } = parseTlsExtensionsDetailed(hsBody.subarray(2, 2 + extTotal), baseOff + 2, 'encrypted_extensions');
      if (summary.alpn.length) params.ALPN = summary.alpn.join(', ');
      if (summary.sni) params.SNI = summary.sni;
      treeChildren.push({ name: `Extensions (${nodes.length})`, byte_range: [baseOff + 2, baseOff + 2 + extTotal], children: nodes });
    }
    desc = `Decrypted TLS 1.3 EncryptedExtensions (${extTotal} B extensions).`;
  } else if (hsType === 0x0d && isTls13 && hsBody.length >= 1) {
    // CertificateRequest (TLS 1.3)
    let p = 0;
    const ctxLen = hsBody[p];
    params.CertificateRequestContextLength = String(ctxLen);
    treeChildren.push({ name: 'CertificateRequestContextLength', value: String(ctxLen), byte_range: [baseOff + p, baseOff + p + 1] });
    p += 1;
    if (ctxLen > 0 && p + ctxLen <= hsBody.length) {
      params.CertificateRequestContext = bytesToHex(hsBody.subarray(p, p + ctxLen));
      treeChildren.push({ name: 'CertificateRequestContext', value: params.CertificateRequestContext, byte_range: [baseOff + p, baseOff + p + ctxLen] });
    }
    p += ctxLen;
    if (p + 2 <= hsBody.length) {
      const extTotal = u16(hsBody, p);
      params.ExtensionsLength = String(extTotal);
      treeChildren.push({ name: 'ExtensionsLength', value: String(extTotal), byte_range: [baseOff + p, baseOff + p + 2] });
      p += 2;
      if (extTotal > 0 && p + extTotal <= hsBody.length) {
        const { summary, nodes } = parseTlsExtensionsDetailed(hsBody.subarray(p, p + extTotal), baseOff + p, 'cert_request');
        if (summary.signatureAlgorithms.length) params.SignatureAlgorithmsCount = String(summary.signatureAlgorithms.length);
        treeChildren.push({ name: `Extensions (${nodes.length})`, byte_range: [baseOff + p, baseOff + p + extTotal], children: nodes });
      }
    }
    desc = `Decrypted TLS 1.3 CertificateRequest (mutual authentication requested).`;
  } else if (hsType === 0x0b) {
    // Certificate (TLS 1.3 has context length prefix; TLS 1.2 starts with 24-bit list length)
    let p = 0;
    if (isTls13 && p < hsBody.length) {
      const ctxLen = hsBody[p];
      treeChildren.push({ name: 'CertificateRequestContextLength', value: String(ctxLen), byte_range: [baseOff + p, baseOff + p + 1] });
      p += 1 + ctxLen;
    }
    if (p + 3 <= hsBody.length) {
      const certsTotalLen = u24(hsBody, p);
      treeChildren.push({ name: 'CertificatesLength', value: `${certsTotalLen} bytes`, byte_range: [baseOff + p, baseOff + p + 3] });
      p += 3;
      const listEnd = Math.min(p + certsTotalLen, hsBody.length);
      const certNodes = [];
      const subjects = [];
      let certIdx = 0;
      while (p + 3 <= listEnd) {
        const certLen = u24(hsBody, p);
        const cStart = p;
        p += 3;
        if (p + certLen > listEnd) break;
        const derBytes = hsBody.subarray(p, p + certLen);
        const parsedCert = parseX509Certificate(derBytes);
        const certChildren = [{ name: 'CertificateLength', value: `${certLen} bytes`, byte_range: [baseOff + cStart, baseOff + cStart + 3] }];
        if (parsedCert) {
          subjects.push(parsedCert.subject || parsedCert.issuer);
          certChildren.push(
            { name: 'Version', value: parsedCert.version },
            { name: 'SerialNumber', value: parsedCert.serialNumber },
            { name: 'SignatureAlgorithm', value: parsedCert.signatureAlgorithm },
            { name: 'Issuer', value: parsedCert.issuer },
            { name: 'Validity', children: [
              { name: 'NotBefore', value: parsedCert.notBefore },
              { name: 'NotAfter', value: parsedCert.notAfter },
            ] },
            { name: 'Subject', value: parsedCert.subject },
            { name: 'SubjectPublicKeyInfo', children: [
              { name: 'Algorithm', value: parsedCert.publicKeyAlgorithm },
              { name: 'KeyBits', value: String(parsedCert.publicKeyLengthBits) },
            ] },
          );
          if (parsedCert.extensions.length) {
            certChildren.push({
              name: `Extensions (${parsedCert.extensions.length})`,
              children: parsedCert.extensions.map((e) => ({
                name: `${e.name}${e.critical ? ' [critical]' : ''}`,
                value: e.summary,
              })),
            });
          }
          if (parsedCert.outerSigLength) {
            certChildren.push({ name: 'Signature', value: `${parsedCert.outerSigAlgorithm} (${parsedCert.outerSigLength} B)` });
          }
        } else {
          certChildren.push({ name: 'DER', value: previewHex(derBytes, 32), byte_range: [baseOff + p, baseOff + p + certLen] });
        }

        const label = parsedCert?.subject ? `Certificate #${certIdx + 1}: ${parsedCert.subject}` : `Certificate #${certIdx + 1} (${certLen} B)`;
        p += certLen;
        let entryExtEnd = p;
        if (isTls13 && p + 2 <= listEnd) {
          const extLen = u16(hsBody, p);
          p += 2;
          if (extLen > 0 && p + extLen <= listEnd) {
            const { nodes } = parseTlsExtensionsDetailed(hsBody.subarray(p, p + extLen), baseOff + p, 'cert_entry');
            certChildren.push({ name: `EntryExtensions (${nodes.length})`, byte_range: [baseOff + p, baseOff + p + extLen], children: nodes });
          }
          p += extLen;
          entryExtEnd = p;
        }
        certNodes.push({ name: label, byte_range: [baseOff + cStart, baseOff + entryExtEnd], children: certChildren });
        certIdx += 1;
      }
      params.CertificateCount = String(certNodes.length);
      if (subjects.length) params.Subject = subjects[0];
      if (subjects.length > 1) params.Issuer = subjects[1];
      treeChildren.push({ name: `Certificates (${certNodes.length})`, children: certNodes });
      desc = `Decrypted ${versionStr} Certificate chain (${certNodes.length} cert${certNodes.length === 1 ? '' : 's'}${subjects[0] ? `: ${subjects[0]}` : ''}).`;
    }
  } else if (hsType === 0x0f && hsBody.length >= 4) {
    // CertificateVerify
    const sigAlgId = u16(hsBody, 0);
    const sigAlgName = TLS_SIGNATURE_ALGORITHMS[sigAlgId] || 'unknown';
    const sigLen = u16(hsBody, 2);
    const sigBytes = hsBody.subarray(4, Math.min(4 + sigLen, hsBody.length));
    params.SignatureAlgorithm = `${sigAlgName} (${hexId(sigAlgId)})`;
    params.SignatureLength = `${sigLen} bytes`;
    treeChildren.push(
      { name: 'SignatureAlgorithm', value: `${sigAlgName} (${hexId(sigAlgId)})`, byte_range: [baseOff, baseOff + 2] },
      { name: 'SignatureLength', value: `${sigLen} bytes`, byte_range: [baseOff + 2, baseOff + 4] },
      { name: 'Signature', value: previewHex(sigBytes, 48), byte_range: [baseOff + 4, baseOff + 4 + sigBytes.length] },
    );
    desc = `Decrypted ${versionStr} CertificateVerify (${sigAlgName}, ${sigLen} B signature).`;
  } else if (hsType === 0x14) {
    // Finished
    const verifyData = bytesToHex(hsBody);
    params.VerifyData = verifyData;
    treeChildren.push({ name: 'VerifyData', value: verifyData, byte_range: [baseOff, baseOff + hsBody.length] });
    desc = `Decrypted ${versionStr} Finished (${hsBody.length} B VerifyData).`;
  } else if (hsType === 0x04 && isTls13 && hsBody.length >= 9) {
    // NewSessionTicket (TLS 1.3 RFC 8446)
    const lifetime = u32(hsBody, 0);
    const ageAdd = u32(hsBody, 4);
    const nonceLen = hsBody[8];
    let p = 9;
    const nonceBytes = hsBody.subarray(p, Math.min(p + nonceLen, hsBody.length));
    const nonceHex = bytesToHex(nonceBytes);
    p += nonceLen;
    params.TicketLifetime = `${lifetime} s`;
    params.TicketAgeAdd = `${ageAdd} (${hexId(ageAdd, 8)})`;
    params.TicketNonce = nonceHex;
    treeChildren.push(
      { name: 'TicketLifetime', value: `${lifetime} s`, byte_range: [baseOff, baseOff + 4] },
      { name: 'TicketAgeAdd', value: `${ageAdd} (${hexId(ageAdd, 8)})`, byte_range: [baseOff + 4, baseOff + 8] },
      { name: 'TicketNonceLength', value: String(nonceLen), byte_range: [baseOff + 8, baseOff + 9] },
      { name: 'TicketNonce', value: nonceHex, byte_range: [baseOff + 9, baseOff + 9 + nonceBytes.length] },
    );
    if (p + 2 <= hsBody.length) {
      const ticketLen = u16(hsBody, p);
      const tLenStart = p;
      p += 2;
      const tBytes = hsBody.subarray(p, Math.min(p + ticketLen, hsBody.length));
      params.TicketLength = `${ticketLen} bytes`;
      treeChildren.push(
        { name: 'TicketLength', value: `${ticketLen} bytes`, byte_range: [baseOff + tLenStart, baseOff + tLenStart + 2] },
        { name: 'Ticket', value: previewHex(tBytes, 32), byte_range: [baseOff + p, baseOff + p + tBytes.length] },
      );
      p += ticketLen;
    }
    if (p + 2 <= hsBody.length) {
      const extLen = u16(hsBody, p);
      treeChildren.push({ name: 'ExtensionsLength', value: String(extLen), byte_range: [baseOff + p, baseOff + p + 2] });
      p += 2;
      if (extLen > 0 && p + extLen <= hsBody.length) {
        const { nodes } = parseTlsExtensionsDetailed(hsBody.subarray(p, p + extLen), baseOff + p, 'ticket');
        treeChildren.push({ name: `Extensions (${nodes.length})`, byte_range: [baseOff + p, baseOff + p + extLen], children: nodes });
      }
    }
    desc = `Decrypted TLS 1.3 NewSessionTicket (lifetime=${lifetime}s, nonce=${nonceHex}, ${params.TicketLength || ''}).`;
  } else if (hsBody.length > 0) {
    treeChildren.push({ name: 'Payload', value: previewHex(hsBody, 48), byte_range: [baseOff, baseOff + hsBody.length] });
  }

  return { hsName, params, treeChildren, desc };
}

function buildTlsMessage({
  name,
  desc,
  direction,
  record,
  params = {},
  treeChildren = null,
  cipherLabel = '',
  decrypted = false,
  rawBytes = null,
}) {
  const displayBytes = rawBytes || record.fullBytes;
  const fullHex = bytesToHex(displayBytes).toUpperCase();
  const headerLen = rawBytes ? 0 : 5;
  const verStr = TLS_VERSION_LABELS[record.legacyVersion] || hexId(record.legacyVersion);
  const tree = [];
  if (!rawBytes) {
    tree.push({
      name: 'TLS Record Header',
      byte_range: [0, Math.min(5, displayBytes.length)],
      children: [
        { name: 'ContentType', value: `${record.contentType === 0x16 ? 'Handshake' : record.contentType === 0x14 ? 'ChangeCipherSpec' : record.contentType === 0x15 ? 'Alert' : 'ApplicationData'} (${record.contentType} / ${hexId(record.contentType, 2)})`, byte_range: [0, 1] },
        { name: 'LegacyVersion', value: `${verStr} (${hexId(record.legacyVersion)})`, byte_range: [1, 3] },
        { name: 'Length', value: `${record.length} bytes`, byte_range: [3, 5] },
      ],
    });
  }
  const children = treeChildren || Object.entries(params).map(([k, v]) => ({ name: k, value: String(v) }));
  if (children.length) {
    tree.push({
      name,
      byte_range: rawBytes ? [0, displayBytes.length] : [5, displayBytes.length],
      children,
    });
  }

  return {
    decodedOk: true,
    frame: record.frameNo,
    ts: Math.round(record.tsRel * 1e6) / 1e6,
    name,
    desc,
    direction,
    stage: 'TLS',
    sport: record.sport,
    dport: record.dport,
    payload_bytes: displayBytes.length,
    session_id: '',
    schema: cipherLabel || verStr,
    validation: decrypted ? 'Web Crypto TLS Decrypted' : 'TLS Record Parser',
    full_hex: fullHex,
    header_len: headerLen,
    payload_label: decrypted ? 'Decrypted TLS Handshake' : 'TLS Record Payload',
    hex_dump: formatHexDump(fullHex),
    raw_xml: '',
    params: {},
    v2g_params: params,
    v2g_tree: tree,
  };
}

// ── Web Crypto helpers ────────────────────────────────────────────────────────

async function hmacSign(subtle, hash, keyBytes, data) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, data));
}

export async function hkdfExpandLabel(subtle, secret, label, context, length, hash) {
  const labelBytes = TEXT_ENCODER.encode(`tls13 ${label}`);
  const info = new Uint8Array(2 + 1 + labelBytes.length + 1 + context.length);
  info[0] = (length >> 8) & 0xff;
  info[1] = length & 0xff;
  info[2] = labelBytes.length;
  info.set(labelBytes, 3);
  info[3 + labelBytes.length] = context.length;
  info.set(context, 4 + labelBytes.length);

  const key = await subtle.importKey('raw', secret, { name: 'HMAC', hash }, false, ['sign']);
  const out = new Uint8Array(length);
  let prev = new Uint8Array(0);
  let off = 0;
  let counter = 1;
  while (off < length) {
    const input = new Uint8Array(prev.length + info.length + 1);
    input.set(prev, 0);
    input.set(info, prev.length);
    input[prev.length + info.length] = counter;
    counter += 1;
    prev = new Uint8Array(await subtle.sign('HMAC', key, input));
    const take = Math.min(prev.length, length - off);
    out.set(prev.subarray(0, take), off);
    off += take;
  }
  return out;
}

export async function tls12Prf(subtle, secret, label, seed, length, hash = 'SHA-256') {
  const labelAndSeed = concatBytes(TEXT_ENCODER.encode(label), seed);
  const key = await subtle.importKey('raw', secret, { name: 'HMAC', hash }, false, ['sign']);
  const out = new Uint8Array(length);
  let a = labelAndSeed;
  let off = 0;
  while (off < length) {
    a = new Uint8Array(await subtle.sign('HMAC', key, a));
    const block = new Uint8Array(await subtle.sign('HMAC', key, concatBytes(a, labelAndSeed)));
    const take = Math.min(block.length, length - off);
    out.set(block.subarray(0, take), off);
    off += take;
  }
  return out;
}

async function aesCbcDecryptRaw(subtle, aesKey, iv, ciphertext) {
  if (ciphertext.length === 0 || ciphertext.length % 16 !== 0) {
    throw new Error('Invalid CBC ciphertext block alignment');
  }
  const lastCtBlock = ciphertext.subarray(ciphertext.length - 16);
  const dummyBlock = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv: lastCtBlock }, aesKey, new Uint8Array(0)));
  const combined = concatBytes(ciphertext, dummyBlock);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, aesKey, combined));
}

function xorTls13Nonce(iv, seq) {
  const nonce = iv.slice();
  let s = seq;
  for (let i = 0; i < 8; i += 1) {
    nonce[nonce.length - 1 - i] ^= Number(s & 0xffn);
    s >>= 8n;
  }
  return nonce;
}

function extractV2gtpFromDecryptedChunks(chunks) {
  if (!chunks.length) return [];
  const totalLen = chunks.reduce((sum, c) => sum + c.data.length, 0);
  const buf = new Uint8Array(totalLen);
  const segs = [];
  let pos = 0;
  for (const c of chunks) {
    segs.push({
      startByte: pos,
      len: c.data.length,
      frameNo: c.frameNo,
      tsRel: c.tsRel,
      sport: c.sport,
      dport: c.dport,
      srcIp: c.srcIp,
      dstIp: c.dstIp,
      tlsLayer: c.tlsLayer || null,
    });
    buf.set(c.data, pos);
    pos += c.data.length;
  }

  const pdus = [];
  let readOff = 0;
  while (readOff + 8 <= buf.length) {
    if (buf[readOff] !== 0x01 || buf[readOff + 1] !== 0xfe) {
      readOff += 1;
      continue;
    }
    const payloadType = (buf[readOff + 2] << 8) | buf[readOff + 3];
    const payloadLen =
      ((buf[readOff + 4] << 24) >>> 0) +
      (buf[readOff + 5] << 16) +
      (buf[readOff + 6] << 8) +
      buf[readOff + 7];
    if (payloadLen > 262144) {
      readOff += 1;
      continue;
    }
    if (readOff + 8 + payloadLen > buf.length) break;

    let owner = segs[0];
    for (const s of segs) {
      if (readOff >= s.startByte && readOff < s.startByte + s.len) {
        owner = s;
        break;
      }
    }
    const fullBytes = buf.slice(readOff, readOff + 8 + payloadLen);
    pdus.push({
      frameNo: owner.frameNo,
      tsRel: owner.tsRel,
      sport: owner.sport,
      dport: owner.dport,
      srcIp: owner.srcIp,
      dstIp: owner.dstIp,
      payloadType,
      payloadLen,
      fullBytes,
      exiBytes: fullBytes.subarray(8),
      decryptedFromTls: true,
      tlsLayer: owner.tlsLayer || null,
    });
    readOff += 8 + payloadLen;
  }
  return pdus;
}

// ── Per-direction TLS 1.3 decryptor ───────────────────────────────────────────

async function decryptTls13Direction({
  subtle,
  records,
  cipher,
  hsSecret,
  appSecret,
  direction,
  tlsMessages,
  errors,
}) {
  const emptyCtx = new Uint8Array(0);
  const makeKeyState = async (secret) => {
    const keyBytes = await hkdfExpandLabel(subtle, secret, 'key', emptyCtx, cipher.keyLen, cipher.hash);
    const iv = await hkdfExpandLabel(subtle, secret, 'iv', emptyCtx, cipher.ivLen, cipher.hash);
    const key = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    return { key, iv, secret };
  };

  let state = hsSecret ? await makeKeyState(hsSecret) : null;
  let seq = 0n;
  let phase = 'handshake';
  let hsBuf = new Uint8Array(0);
  let decryptedRecords = 0;
  const appChunks = [];

  for (const rec of records) {
    if (rec.contentType !== 0x17) continue;
    if (!state) {
      errors.push(`${direction}: missing TLS 1.3 handshake/traffic secret`);
      break;
    }

    const nonce = xorTls13Nonce(state.iv, seq);
    let plaintext;
    try {
      plaintext = new Uint8Array(
        await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: rec.header, tagLength: 128 }, state.key, rec.body),
      );
    } catch (err) {
      errors.push(`${direction}: TLS 1.3 ${phase} record decrypt failed (seq=${seq}): ${err?.message || err}`);
      break;
    }
    seq += 1n;
    decryptedRecords += 1;

    let end = plaintext.length - 1;
    while (end >= 0 && plaintext[end] === 0) end -= 1;
    if (end < 0) continue;
    const innerCt = plaintext[end];
    const data = plaintext.subarray(0, end);

    if (innerCt === 0x16) {
      hsBuf = hsBuf.length ? concatBytes(hsBuf, data) : new Uint8Array(data);
      let p = 0;
      while (p + 4 <= hsBuf.length) {
        const hsType = hsBuf[p];
        const hsLen = u24(hsBuf, p + 1);
        if (p + 4 + hsLen > hsBuf.length) break;
        const hsRaw = hsBuf.subarray(p, p + 4 + hsLen);
        const hsBody = hsBuf.subarray(p + 4, p + 4 + hsLen);
        const detail = buildDecryptedHandshakeDetails(hsType, hsBody, true, 4);
        tlsMessages.push(
          buildTlsMessage({
            name: `TLS_${detail.hsName}`,
            desc: detail.desc,
            direction,
            record: rec,
            cipherLabel: cipher.name,
            decrypted: true,
            rawBytes: hsRaw,
            params: detail.params,
            treeChildren: detail.treeChildren,
          }),
        );
        if (phase === 'handshake' && hsType === 0x14 && appSecret) {
          state = await makeKeyState(appSecret);
          seq = 0n;
          phase = 'application';
        } else if (phase === 'application' && hsType === 0x18 && hsBody.length >= 1) {
          const nextSecret = await hkdfExpandLabel(subtle, state.secret, 'traffic upd', emptyCtx, state.secret.length, cipher.hash);
          state = await makeKeyState(nextSecret);
          seq = 0n;
        }
        p += 4 + hsLen;
      }
      hsBuf = hsBuf.subarray(p);
    } else if (innerCt === 0x15 && data.length >= 2) {
      const level = data[0] === 2 ? 'fatal' : 'warning';
      const desc = TLS_ALERT_DESCRIPTIONS[data[1]] || `code_${data[1]}`;
      tlsMessages.push(
        buildTlsMessage({
          name: 'TLS_Alert',
          desc: `Decrypted TLS 1.3 ${level} alert: ${desc}.`,
          direction,
          record: rec,
          cipherLabel: cipher.name,
          decrypted: true,
          rawBytes: data,
          params: { Level: level, Description: `${desc} (${data[1]})` },
        }),
      );
    } else if (innerCt === 0x17) {
      appChunks.push({
        data,
        frameNo: rec.frameNo,
        tsRel: rec.tsRel,
        sport: rec.sport,
        dport: rec.dport,
        srcIp: rec.srcIp,
        dstIp: rec.dstIp,
        tlsLayer: {
          version: 'TLSv1.3',
          legacyVersion: rec.legacyVersion,
          length: rec.length,
          seq: Number(seq - 1n),
          cipherName: cipher.name,
        },
      });
    }
  }

  return { decryptedRecords, appChunks };
}

// ── Per-direction TLS 1.2 decryptor ───────────────────────────────────────────

async function decryptTls12Direction({
  subtle,
  records,
  cipher,
  writeKeyBytes,
  implicitIv,
  macKeyBytes,
  encryptThenMac,
  direction,
  tlsMessages,
  errors,
}) {
  const algoName = cipher.mode === 'gcm' ? 'AES-GCM' : 'AES-CBC';
  const usages = cipher.mode === 'cbc' ? ['decrypt', 'encrypt'] : ['decrypt'];
  const aesKey = await subtle.importKey('raw', writeKeyBytes, algoName, false, usages);
  let seq = 0n;
  let active = false;
  let decryptedRecords = 0;
  const appChunks = [];

  for (const rec of records) {
    if (rec.contentType === 0x14) {
      active = true;
      seq = 0n;
      continue;
    }
    if (!active) continue;
    if (rec.contentType !== 0x17 && rec.contentType !== 0x15 && rec.contentType !== 0x16) continue;

    let plaintext;
    try {
      if (cipher.mode === 'gcm') {
        if (rec.body.length < 8 + 16) throw new Error('GCM record shorter than nonce + tag');
        const explicitNonce = rec.body.subarray(0, 8);
        const ctAndTag = rec.body.subarray(8);
        const nonce = concatBytes(implicitIv, explicitNonce);
        const ptLen = ctAndTag.length - 16;
        const aad = concatBytes(
          u64BE(seq),
          new Uint8Array([rec.contentType, (rec.legacyVersion >> 8) & 0xff, rec.legacyVersion & 0xff, (ptLen >> 8) & 0xff, ptLen & 0xff]),
        );
        plaintext = new Uint8Array(
          await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, aesKey, ctAndTag),
        );
      } else if (encryptThenMac) {
        if (rec.body.length < 16 + 16 + cipher.macLen) throw new Error('EtM CBC record too short');
        const encPart = rec.body.subarray(0, rec.body.length - cipher.macLen);
        const mac = rec.body.subarray(rec.body.length - cipher.macLen);
        const macInput = concatBytes(
          u64BE(seq),
          new Uint8Array([rec.contentType, (rec.legacyVersion >> 8) & 0xff, rec.legacyVersion & 0xff, (encPart.length >> 8) & 0xff, encPart.length & 0xff]),
          encPart,
        );
        const expectedMac = await hmacSign(subtle, cipher.macHash, macKeyBytes, macInput);
        if (!equalBytes(mac, expectedMac)) throw new Error('CBC EtM HMAC verification failed');
        const iv = encPart.subarray(0, 16);
        const raw = await aesCbcDecryptRaw(subtle, aesKey, iv, encPart.subarray(16));
        const padLen = raw[raw.length - 1] + 1;
        if (padLen > raw.length) throw new Error('Invalid CBC padding length');
        plaintext = raw.subarray(0, raw.length - padLen);
      } else {
        if (rec.body.length < 32) throw new Error('CBC record too short');
        const iv = rec.body.subarray(0, 16);
        const raw = await aesCbcDecryptRaw(subtle, aesKey, iv, rec.body.subarray(16));
        const padLen = raw[raw.length - 1] + 1;
        if (padLen > raw.length) throw new Error('Invalid CBC padding length');
        const unpadded = raw.subarray(0, raw.length - padLen);
        if (unpadded.length < cipher.macLen) throw new Error('CBC record shorter than MAC');
        const contentLen = unpadded.length - cipher.macLen;
        plaintext = unpadded.subarray(0, contentLen);
        const mac = unpadded.subarray(contentLen);
        const macInput = concatBytes(
          u64BE(seq),
          new Uint8Array([rec.contentType, (rec.legacyVersion >> 8) & 0xff, rec.legacyVersion & 0xff, (contentLen >> 8) & 0xff, contentLen & 0xff]),
          plaintext,
        );
        const expectedMac = await hmacSign(subtle, cipher.macHash, macKeyBytes, macInput);
        if (!equalBytes(mac, expectedMac)) throw new Error('CBC HMAC verification failed');
      }
    } catch (err) {
      errors.push(`${direction}: TLS 1.2 decrypt failed (seq=${seq}): ${err?.message || err}`);
      break;
    }

    seq += 1n;
    decryptedRecords += 1;

    if (rec.contentType === 0x16 && plaintext.length >= 4) {
      const hsType = plaintext[0];
      const hsLen = u24(plaintext, 1);
      const hsBody = plaintext.subarray(4, Math.min(4 + hsLen, plaintext.length));
      const detail = buildDecryptedHandshakeDetails(hsType, hsBody, false, 4);
      tlsMessages.push(
        buildTlsMessage({
          name: `TLS_${detail.hsName}`,
          desc: detail.desc,
          direction,
          record: rec,
          cipherLabel: cipher.name,
          decrypted: true,
          rawBytes: plaintext,
          params: detail.params,
          treeChildren: detail.treeChildren,
        }),
      );
    } else if (rec.contentType === 0x15 && plaintext.length >= 2) {
      const level = plaintext[0] === 2 ? 'fatal' : 'warning';
      const desc = TLS_ALERT_DESCRIPTIONS[plaintext[1]] || `code_${plaintext[1]}`;
      tlsMessages.push(
        buildTlsMessage({
          name: 'TLS_Alert',
          desc: `Decrypted TLS 1.2 ${level} alert: ${desc}.`,
          direction,
          record: rec,
          cipherLabel: cipher.name,
          decrypted: true,
          rawBytes: plaintext,
          params: { Level: level, Description: `${desc} (${plaintext[1]})` },
        }),
      );
    } else if (rec.contentType === 0x17) {
      appChunks.push({
        data: plaintext,
        frameNo: rec.frameNo,
        tsRel: rec.tsRel,
        sport: rec.sport,
        dport: rec.dport,
        srcIp: rec.srcIp,
        dstIp: rec.dstIp,
        tlsLayer: {
          version: 'TLSv1.2',
          legacyVersion: rec.legacyVersion,
          length: rec.length,
          seq: Number(seq - 1n),
          cipherName: cipher.name,
        },
      });
    }
  }

  return { decryptedRecords, appChunks };
}

// ── Public orchestrator ───────────────────────────────────────────────────────

export async function processTlsStreams(tcpStreams, keyLog = null, opts = {}) {
  const tlsMessages = [];
  const decryptedV2gtpFrames = [];
  const errors = [];
  const sessions = [];
  let totalDecryptedRecords = 0;

  if (!tcpStreams || !tcpStreams.size) {
    return {
      detected: false,
      decrypted: false,
      tlsMessages,
      decryptedV2gtpFrames,
      summary: {
        detected: false,
        decrypted: false,
        sessions: [],
        decryptedRecords: 0,
        decryptedV2gtpCount: 0,
        errors,
      },
    };
  }

  const subtle = globalThis.crypto?.subtle || null;
  const visitedFlows = new Set();

  for (const [flowKey, stream] of tcpStreams.entries()) {
    if (visitedFlows.has(flowKey) || !stream?.hasTlsRecords) continue;

    const [srcPart, dstPart] = flowKey.split('->');
    const revKey = `${dstPart}->${srcPart}`;
    const revStream = tcpStreams.get(revKey) || null;
    visitedFlows.add(flowKey);
    if (revStream) visitedFlows.add(revKey);

    const recsA = parseTlsRecordsFromStream(stream);
    const recsB = revStream ? parseTlsRecordsFromStream(revStream) : [];

    let clientRecs = recsA;
    let serverRecs = recsB;
    let ch = null;
    let chRec = null;
    let sh = null;
    let shRec = null;

    const findHello = (recs, type) => {
      for (const r of recs) {
        if (r.contentType === 0x16 && r.body.length >= 4 && r.body[0] === type) {
          const hsLen = u24(r.body, 1);
          const hsBody = r.body.subarray(4, Math.min(4 + hsLen, r.body.length));
          return { rec: r, body: hsBody };
        }
      }
      return null;
    };

    const chA = findHello(recsA, 0x01);
    const chB = findHello(recsB, 0x01);
    if (chA) {
      chRec = chA.rec;
      ch = parseClientHelloDetailed(chA.body, 9);
      clientRecs = recsA;
      serverRecs = recsB;
    } else if (chB) {
      chRec = chB.rec;
      ch = parseClientHelloDetailed(chB.body, 9);
      clientRecs = recsB;
      serverRecs = recsA;
    }

    const shHit = findHello(serverRecs, 0x02);
    if (shHit) {
      shRec = shHit.rec;
      sh = parseServerHelloDetailed(shHit.body, 9);
    }

    if (!ch && !sh) continue;

    const cipherSuite = sh?.cipherSuite ?? null;
    const cipherInfo = cipherSuite !== null ? TLS_CIPHER_SUITES[cipherSuite] || null : null;
    const tlsVerCode = sh?.negotiatedVersion ?? ch?.legacyVersion ?? 0x0303;
    const versionLabel = TLS_VERSION_LABELS[tlsVerCode] || hexId(tlsVerCode);
    const cipherName = cipherInfo?.name || (cipherSuite !== null ? hexId(cipherSuite) : 'Unknown');
    const isTls13 = tlsVerCode === 0x0304 || Boolean(cipherInfo?.tls13);

    if (ch && chRec) {
      tlsMessages.push(
        buildTlsMessage({
          name: 'TLS_ClientHello',
          desc: `EV initiates TLS handshake (offered ${ch.cipherSuites.length} cipher suites).`,
          direction: 'EV -> EVSE',
          record: chRec,
          cipherLabel: versionLabel,
          treeChildren: ch.treeChildren,
          params: {
            LegacyVersion: TLS_VERSION_LABELS[ch.legacyVersion] || hexId(ch.legacyVersion),
            ClientRandom: ch.randomHex,
            CipherSuitesCount: String(ch.cipherSuites.length),
            ...(ch.exts.sni ? { SNI: ch.exts.sni } : {}),
            ...(ch.exts.alpn.length ? { ALPN: ch.exts.alpn.join(', ') } : {}),
            ...(ch.exts.keyShareGroups.length ? { KeyShare: ch.exts.keyShareGroups.join(', ') } : {}),
          },
        }),
      );
    }
    if (sh && shRec) {
      tlsMessages.push(
        buildTlsMessage({
          name: 'TLS_ServerHello',
          desc: `EVSE selects ${versionLabel} with ${cipherName}.`,
          direction: 'EVSE -> EV',
          record: shRec,
          cipherLabel: cipherName,
          treeChildren: sh.treeChildren,
          params: {
            TLS_Version: versionLabel,
            CipherSuite: `${cipherName} (${hexId(cipherSuite)})`,
            ServerRandom: sh.randomHex,
            ...(sh.exts.keyShareGroups.length ? { KeyShare: sh.exts.keyShareGroups.join(', ') } : {}),
            ...(sh.exts.encryptThenMac ? { EncryptThenMAC: 'enabled' } : {}),
            ...(sh.exts.extendedMasterSecret ? { ExtendedMasterSecret: 'enabled' } : {}),
          },
        }),
      );
    }

    for (const [recs, dir] of [[clientRecs, 'EV -> EVSE'], [serverRecs, 'EVSE -> EV']]) {
      let seenCcs = false;
      for (const r of recs) {
        if (r.contentType === 0x14 && !seenCcs) {
          seenCcs = true;
          tlsMessages.push(
            buildTlsMessage({
              name: 'TLS_ChangeCipherSpec',
              desc: isTls13 ? 'TLS 1.3 middlebox compatibility ChangeCipherSpec.' : 'TLS 1.2 switches record layer to encrypted cipher state.',
              direction: dir,
              record: r,
              cipherLabel: cipherName,
              params: { TLS_Version: versionLabel, ChangeCipherSpecMessage: r.body.length ? `${r.body[0]} (${hexId(r.body[0], 2)})` : '1 (0x01)' },
            }),
          );
        } else if (r.contentType === 0x15 && !seenCcs && r.body.length >= 2) {
          const level = r.body[0] === 2 ? 'fatal' : 'warning';
          const desc = TLS_ALERT_DESCRIPTIONS[r.body[1]] || `code_${r.body[1]}`;
          tlsMessages.push(
            buildTlsMessage({
              name: 'TLS_Alert',
              desc: `Plaintext TLS ${level} alert: ${desc}.`,
              direction: dir,
              record: r,
              cipherLabel: cipherName,
              params: { Level: level, Description: `${desc} (${r.body[1]})` },
            }),
          );
        }
      }
    }

    const sessionInfo = {
      clientRandom: ch?.randomHex || '',
      version: versionLabel,
      cipherSuite: cipherSuite !== null ? hexId(cipherSuite) : '',
      cipherName,
      sni: ch?.exts.sni || '',
      decrypted: false,
      keyMatched: false,
      decryptedRecords: 0,
      decryptedV2gtpCount: 0,
      error: '',
    };

    if (ch && sh && keyLog) {
      if (!subtle) {
        sessionInfo.error = 'Web Crypto (crypto.subtle) unavailable — serve over HTTPS or http://localhost to decrypt TLS.';
        errors.push(sessionInfo.error);
      } else if (!cipherInfo || cipherInfo.mode === 'chacha') {
        sessionInfo.error = `Cipher suite ${cipherName} is not yet supported for browser decryption.`;
        errors.push(sessionInfo.error);
      } else if (isTls13) {
        const bucket = keyLog.tls13Secrets.get(ch.randomHex);
        if (bucket && (bucket.CLIENT_TRAFFIC_SECRET_0 || bucket.SERVER_TRAFFIC_SECRET_0)) {
          sessionInfo.keyMatched = true;
          const cRes = await decryptTls13Direction({
            subtle,
            records: clientRecs,
            cipher: cipherInfo,
            hsSecret: bucket.CLIENT_HANDSHAKE_TRAFFIC_SECRET || null,
            appSecret: bucket.CLIENT_TRAFFIC_SECRET_0 || null,
            direction: 'EV -> EVSE',
            tlsMessages,
            errors,
          });
          const sRes = await decryptTls13Direction({
            subtle,
            records: serverRecs,
            cipher: cipherInfo,
            hsSecret: bucket.SERVER_HANDSHAKE_TRAFFIC_SECRET || null,
            appSecret: bucket.SERVER_TRAFFIC_SECRET_0 || null,
            direction: 'EVSE -> EV',
            tlsMessages,
            errors,
          });
          const cPdus = extractV2gtpFromDecryptedChunks(cRes.appChunks);
          const sPdus = extractV2gtpFromDecryptedChunks(sRes.appChunks);
          decryptedV2gtpFrames.push(...cPdus, ...sPdus);
          sessionInfo.decryptedRecords = cRes.decryptedRecords + sRes.decryptedRecords;
          sessionInfo.decryptedV2gtpCount = cPdus.length + sPdus.length;
          sessionInfo.decrypted = sessionInfo.decryptedRecords > 0;
          totalDecryptedRecords += sessionInfo.decryptedRecords;
        }
      } else {
        const masterSecret = keyLog.tls12MasterSecrets.get(ch.randomHex);
        if (masterSecret) {
          sessionInfo.keyMatched = true;
          const prfHash = cipherInfo.mode === 'gcm' ? cipherInfo.hash : cipherInfo.prfHash;
          const macLen = cipherInfo.mode === 'cbc' ? cipherInfo.macLen : 0;
          const ivLen = cipherInfo.ivLen;
          const keyBlockLen = 2 * macLen + 2 * cipherInfo.keyLen + 2 * ivLen;
          const keyBlock = await tls12Prf(
            subtle,
            masterSecret,
            'key expansion',
            concatBytes(sh.random, ch.random),
            keyBlockLen,
            prfHash,
          );
          let off = 0;
          const clientMac = keyBlock.subarray(off, off + macLen); off += macLen;
          const serverMac = keyBlock.subarray(off, off + macLen); off += macLen;
          const clientKey = keyBlock.subarray(off, off + cipherInfo.keyLen); off += cipherInfo.keyLen;
          const serverKey = keyBlock.subarray(off, off + cipherInfo.keyLen); off += cipherInfo.keyLen;
          const clientIv = keyBlock.subarray(off, off + ivLen); off += ivLen;
          const serverIv = keyBlock.subarray(off, off + ivLen);

          const cRes = await decryptTls12Direction({
            subtle,
            records: clientRecs,
            cipher: cipherInfo,
            writeKeyBytes: clientKey,
            implicitIv: clientIv,
            macKeyBytes: clientMac,
            encryptThenMac: sh.exts.encryptThenMac,
            direction: 'EV -> EVSE',
            tlsMessages,
            errors,
          });
          const sRes = await decryptTls12Direction({
            subtle,
            records: serverRecs,
            cipher: cipherInfo,
            writeKeyBytes: serverKey,
            implicitIv: serverIv,
            macKeyBytes: serverMac,
            encryptThenMac: sh.exts.encryptThenMac,
            direction: 'EVSE -> EV',
            tlsMessages,
            errors,
          });
          const cPdus = extractV2gtpFromDecryptedChunks(cRes.appChunks);
          const sPdus = extractV2gtpFromDecryptedChunks(sRes.appChunks);
          decryptedV2gtpFrames.push(...cPdus, ...sPdus);
          sessionInfo.decryptedRecords = cRes.decryptedRecords + sRes.decryptedRecords;
          sessionInfo.decryptedV2gtpCount = cPdus.length + sPdus.length;
          sessionInfo.decrypted = sessionInfo.decryptedRecords > 0;
          totalDecryptedRecords += sessionInfo.decryptedRecords;
        }
      }
    }

    sessions.push(sessionInfo);
  }

  const decrypted = sessions.some((s) => s.decrypted);
  const primary = sessions.find((s) => s.decrypted) || sessions[0] || null;
  return {
    detected: sessions.length > 0,
    decrypted,
    tlsMessages,
    decryptedV2gtpFrames,
    summary: {
      detected: sessions.length > 0,
      decrypted,
      version: primary?.version || '',
      cipherSuite: primary?.cipherSuite || '',
      cipherName: primary?.cipherName || '',
      sni: primary?.sni || '',
      keySource: opts.keySource || '',
      sessions,
      decryptedRecords: totalDecryptedRecords,
      decryptedV2gtpCount: decryptedV2gtpFrames.length,
      errors,
    },
  };
}
