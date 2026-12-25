/**
 * Minimal zero-dependency ASN.1 DER parser for X.509 certificates carried
 * inside TLS Certificate handshake messages.
 */

import { bytesToHex } from './slacDecoder.js';

const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });

const OID_NAMES = {
  '2.5.4.3': 'CN',
  '2.5.4.4': 'SN',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.37': 'extKeyUsage',
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.2.1': 'id-ecPublicKey',
  '1.2.840.10045.3.1.7': 'prime256v1 (secp256r1)',
  '1.3.132.0.34': 'secp384r1',
  '1.3.132.0.35': 'secp521r1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
};

function readTlv(bytes, off, end = bytes.length) {
  if (off + 2 > end) return null;
  const tag = bytes[off];
  let len = bytes[off + 1];
  let hdrLen = 2;
  if (len & 0x80) {
    const numBytes = len & 0x7f;
    if (numBytes === 0 || numBytes > 4 || off + 2 + numBytes > end) return null;
    len = 0;
    for (let i = 0; i < numBytes; i += 1) {
      len = (len << 8) | bytes[off + 2 + i];
    }
    hdrLen = 2 + numBytes;
  }
  const valStart = off + hdrLen;
  const valEnd = valStart + len;
  if (valEnd > end) return null;
  return { tag, start: off, valStart, valEnd, len, end: valEnd, value: bytes.subarray(valStart, valEnd) };
}

function readChildren(bytes, tlv) {
  const out = [];
  let p = tlv.valStart;
  while (p < tlv.valEnd) {
    const child = readTlv(bytes, p, tlv.valEnd);
    if (!child) break;
    out.push(child);
    p = child.end;
  }
  return out;
}

function decodeOid(bytes) {
  if (!bytes.length) return '';
  const first = bytes[0];
  const parts = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i += 1) {
    const b = bytes[i];
    val = (val << 7) | (b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

function formatOid(bytes) {
  const oid = decodeOid(bytes);
  return OID_NAMES[oid] ? `${OID_NAMES[oid]} (${oid})` : oid;
}

function decodeTime(tlv) {
  const s = TEXT_DECODER.decode(tlv.value);
  if (tlv.tag === 0x17 && s.length >= 12) {
    // UTCTime: YYMMDDHHMMSSZ
    const yy = Number(s.slice(0, 2));
    const yyyy = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${yyyy}-${s.slice(2, 4)}-${s.slice(4, 6)} ${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)} UTC`;
  }
  if (tlv.tag === 0x18 && s.length >= 14) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)} ${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)} UTC`;
  }
  return s;
}

function decodeName(bytes, nameTlv) {
  const rdns = readChildren(bytes, nameTlv);
  const parts = [];
  for (const rdn of rdns) {
    for (const attr of readChildren(bytes, rdn)) {
      const pair = readChildren(bytes, attr);
      if (pair.length >= 2) {
        const oid = decodeOid(pair[0].value);
        const key = OID_NAMES[oid] || oid;
        const val = TEXT_DECODER.decode(pair[1].value);
        parts.push(`${key}=${val}`);
      }
    }
  }
  return parts.join(', ');
}

function decodeAlgId(bytes, algTlv) {
  const parts = readChildren(bytes, algTlv);
  if (!parts.length) return 'unknown';
  const main = formatOid(parts[0].value);
  if (parts.length > 1 && parts[1].tag === 0x06) {
    return `${main}, ${formatOid(parts[1].value)}`;
  }
  return main;
}

function decodeExtensions(bytes, extCtxTlv) {
  const seq = readChildren(bytes, extCtxTlv)[0];
  if (!seq || seq.tag !== 0x30) return [];
  const exts = [];
  for (const extTlv of readChildren(bytes, seq)) {
    if (extTlv.tag !== 0x30) continue;
    const fields = readChildren(bytes, extTlv);
    if (fields.length < 2) continue;
    const oid = decodeOid(fields[0].value);
    const name = OID_NAMES[oid] || oid;
    const critical = fields[1].tag === 0x01 ? fields[1].value[0] !== 0 : false;
    const valTlv = fields[fields.length - 1];
    let summary = `${valTlv.len} B`;
    if (oid === '2.5.29.19' && valTlv.tag === 0x04) {
      // basicConstraints
      const inner = readTlv(valTlv.value, 0);
      if (inner && inner.tag === 0x30) {
        const bc = readChildren(valTlv.value, inner);
        const isCa = bc.some((c) => c.tag === 0x01 && c.value[0] !== 0);
        summary = `CA=${isCa}`;
      }
    } else if (oid === '2.5.29.17' && valTlv.tag === 0x04) {
      // subjectAltName
      const inner = readTlv(valTlv.value, 0);
      if (inner && inner.tag === 0x30) {
        const names = readChildren(valTlv.value, inner).map((g) => {
          if (g.tag === 0x82) return `DNS:${TEXT_DECODER.decode(g.value)}`;
          if (g.tag === 0x86) return `URI:${TEXT_DECODER.decode(g.value)}`;
          if (g.tag === 0x87 && g.len === 4) return `IP:${[...g.value].join('.')}`;
          return `tag0x${g.tag.toString(16)}:${bytesToHex(g.value)}`;
        });
        if (names.length) summary = names.join(', ');
      }
    }
    exts.push({ name, critical, summary, oid });
  }
  return exts;
}

/**
 * Parse a DER-encoded X.509 certificate into structured metadata.
 */
export function parseX509Certificate(derBytes) {
  try {
    const certTlv = readTlv(derBytes, 0);
    if (!certTlv || certTlv.tag !== 0x30) return null;
    const top = readChildren(derBytes, certTlv);
    if (top.length < 3 || top[0].tag !== 0x30) return null;

    const tbs = readChildren(derBytes, top[0]);
    let idx = 0;
    let version = 1;
    if (tbs[0]?.tag === 0xa0) {
      const vTlv = readChildren(derBytes, tbs[0])[0];
      if (vTlv && vTlv.tag === 0x02 && vTlv.len >= 1) version = vTlv.value[0] + 1;
      idx = 1;
    }

    const serialTlv = tbs[idx++];
    const sigAlgTlv = tbs[idx++];
    const issuerTlv = tbs[idx++];
    const validityTlv = tbs[idx++];
    const subjectTlv = tbs[idx++];
    const spkiTlv = tbs[idx++];

    const validityParts = validityTlv ? readChildren(derBytes, validityTlv) : [];
    const spkiParts = spkiTlv ? readChildren(derBytes, spkiTlv) : [];
    const spkiAlg = spkiParts[0] ? decodeAlgId(derBytes, spkiParts[0]) : 'unknown';
    // Public key bit string excludes leading unused-bits byte
    const pubKeyBits = spkiParts[1]?.tag === 0x03 && spkiParts[1].len > 1
      ? (spkiParts[1].len - 1) * 8
      : 0;

    let extensions = [];
    for (let i = idx; i < tbs.length; i += 1) {
      if (tbs[i].tag === 0xa3) {
        extensions = decodeExtensions(derBytes, tbs[i]);
        break;
      }
    }

    return {
      length: derBytes.length,
      version: `v${version}`,
      serialNumber: serialTlv ? bytesToHex(serialTlv.value, ':').toUpperCase() : '',
      signatureAlgorithm: sigAlgTlv ? decodeAlgId(derBytes, sigAlgTlv) : '',
      issuer: issuerTlv ? decodeName(derBytes, issuerTlv) : '',
      notBefore: validityParts[0] ? decodeTime(validityParts[0]) : '',
      notAfter: validityParts[1] ? decodeTime(validityParts[1]) : '',
      subject: subjectTlv ? decodeName(derBytes, subjectTlv) : '',
      publicKeyAlgorithm: spkiAlg,
      publicKeyLengthBits: pubKeyBits,
      extensions,
      outerSigAlgorithm: top[1] ? decodeAlgId(derBytes, top[1]) : '',
      outerSigLength: top[2]?.tag === 0x03 && top[2].len > 1 ? top[2].len - 1 : 0,
    };
  } catch {
    return null;
  }
}
