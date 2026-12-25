import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseCaptureFile } from '../src/pcapParser.js';
import { parseTlsKeyLog, looksLikeKeyLogText } from '../src/tlsKeyLog.js';
import { tls12Prf } from '../src/tlsDecryptor.js';
import { analyzePcapBufferAsync } from '../src/analyzer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const parentDir = path.resolve(root, '..');
const sapGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/sap.grs.json'), 'utf8'));
const iso2Grammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/iso2.grs.json'), 'utf8'));
const dinGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/din70121.grs.json'), 'utf8'));
const iso20CommonGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/iso20_common.grs.json'), 'utf8'));
const iso20DcGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/iso20_dc.grs.json'), 'utf8'));
const iso20AcGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/iso20_ac.grs.json'), 'utf8'));
const grammars = {
  sap: sapGrammar,
  iso2: iso2Grammar,
  din70121: dinGrammar,
  iso20Common: iso20CommonGrammar,
  iso20Dc: iso20DcGrammar,
  iso20Ac: iso20AcGrammar,
};

const SAMPLE_PCAP = path.join(parentDir, 'session_20261004_220840_ISO20_DC_TLS13_Dynamic.pcap');
const SAMPLE_KEY = path.join(parentDir, 'session_20261004_220840_ISO20_DC_TLS13_Dynamic_key.txt');

const { subtle } = globalThis.crypto;
const u16LE = (n) => [n & 0xff, (n >> 8) & 0xff];
const u16BE = (n) => [(n >> 8) & 0xff, n & 0xff];
const u24BE = (n) => [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
const u32LE = (n) => [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff];
const u32BE = (n) => [(n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
const u64BE = (n) => {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i -= 1) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
};
const fromHex = (hex) => Uint8Array.from(hex.match(/.{2}/g), (b) => parseInt(b, 16));
const toHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
const concat = (...arrs) => {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

function tlsRecord(ct, ver, body) {
  return new Uint8Array([ct, (ver >> 8) & 0xff, ver & 0xff, (body.length >> 8) & 0xff, body.length & 0xff, ...body]);
}

function buildClientHello(random, cipherSuite) {
  const body = new Uint8Array([
    0x03, 0x03,
    ...random,
    0x00, // session_id len
    0x00, 0x02, ...u16BE(cipherSuite),
    0x01, 0x00, // compression
  ]);
  return tlsRecord(0x16, 0x0301, new Uint8Array([0x01, ...u24BE(body.length), ...body]));
}

function buildServerHello(random, cipherSuite, exts = []) {
  const extBytes = new Uint8Array(exts);
  const body = new Uint8Array([
    0x03, 0x03,
    ...random,
    0x00, // session_id len
    ...u16BE(cipherSuite),
    0x00, // compression
    ...(extBytes.length ? [...u16BE(extBytes.length), ...extBytes] : []),
  ]);
  return tlsRecord(0x16, 0x0303, new Uint8Array([0x02, ...u24BE(body.length), ...body]));
}

function wrapPcapLoopback(pkts) {
  const out = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32LE(65535), ...u32LE(0)];
  for (const { sec, usec, sport, dport, seq, data } of pkts) {
    const ip = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const tcp = [...u16BE(sport), ...u16BE(dport), ...u32BE(seq), ...u32BE(1), 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0, ...data];
    const frame = [0x1e, 0, 0, 0, 0x60, 0, 0, 0, ...u16BE(tcp.length), 6, 64, ...ip, ...ip, ...tcp];
    out.push(...u32LE(sec), ...u32LE(usec), ...u32LE(frame.length), ...u32LE(frame.length), ...frame);
  }
  return new Uint8Array(out).buffer;
}

function appendDsbToPcapng(pcapngBytes, keyLogText) {
  const secretBytes = new TextEncoder().encode(keyLogText);
  const pad = (4 - (secretBytes.length % 4)) % 4;
  const blockLen = 20 + secretBytes.length + pad;
  const dsb = new Uint8Array([
    ...u32LE(0x0000000a),
    ...u32LE(blockLen),
    ...u32LE(0x544c534b), // "TLSK"
    ...u32LE(secretBytes.length),
    ...secretBytes,
    ...Array(pad).fill(0),
    ...u32LE(blockLen),
  ]);
  return concat(pcapngBytes, dsb).buffer;
}

test('parseTlsKeyLog deduplicates entries and ignores comments and invalid CLIENT_RANDOM lengths', () => {
  const cr = '3e4bb74733f50030032caa3128c8b58e3c3af257c29dde63d896efe5794228bf';
  const s48 = 'aa'.repeat(48);
  const s48b = 'bb'.repeat(48);
  const text = [
    '# comment line',
    `SERVER_HANDSHAKE_TRAFFIC_SECRET ${cr} ${s48}`,
    `SERVER_HANDSHAKE_TRAFFIC_SECRET ${cr} ${s48}`, // duplicate
    `CLIENT_RANDOM ${'00'.repeat(32)} ${'11'.repeat(32)}`, // invalid 32-byte master secret
    `CLIENT_RANDOM ${cr} ${s48b}`, // valid 48-byte master secret
  ].join('\n');

  assert.equal(looksLikeKeyLogText(text), true);
  assert.equal(looksLikeKeyLogText('just some random text file'), false);
  const parsed = parseTlsKeyLog(text);
  assert.equal(parsed.clientRandomCount, 1);
  assert.equal(parsed.entryCount, 2);
  assert.equal(parsed.tls13Secrets.get(cr).SERVER_HANDSHAKE_TRAFFIC_SECRET.length, 48);
  assert.equal(parsed.tls12MasterSecrets.get(cr).length, 48);
});

test('pcapParser extracts embedded PCAPNG DSB (TLSK) secrets', () => {
  const shb = [...u32LE(0x0a0d0d0a), ...u32LE(28), ...u32LE(0x1a2b3c4d), 1, 0, 0, 0, ...Array(8).fill(0xff), ...u32LE(28)];
  const idb = [...u32LE(0x00000001), ...u32LE(20), 1, 0, 0, 0, ...u32LE(65535), ...u32LE(20)];
  const secret = `CLIENT_RANDOM ${'ab'.repeat(32)} ${'cd'.repeat(48)}\n`;
  const ab = appendDsbToPcapng(new Uint8Array([...shb, ...idb]), secret);
  const parsed = parseCaptureFile(ab);
  assert.equal(parsed.tlsKeyLogs.length, 1);
  assert.equal(parsed.tlsKeyLogs[0], secret);
});

test('decrypts TLS 1.2 AES-128-GCM-SHA256 capture into decoded SAP messages', async () => {
  const clientRandom = fromHex('01'.repeat(32));
  const serverRandom = fromHex('02'.repeat(32));
  const masterSecret = fromHex('03'.repeat(48));
  const cs = 0xc02f; // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  const kb = await tls12Prf(subtle, masterSecret, 'key expansion', concat(serverRandom, clientRandom), 40, 'SHA-256');
  const cKey = await subtle.importKey('raw', kb.subarray(0, 16), 'AES-GCM', false, ['encrypt']);
  const sKey = await subtle.importKey('raw', kb.subarray(16, 32), 'AES-GCM', false, ['encrypt']);
  const cIv = kb.subarray(32, 36);
  const sIv = kb.subarray(36, 40);

  const encGcm = async (key, impIv, seq, pt) => {
    const expNonce = u64BE(seq + 100n);
    const aad = concat(u64BE(seq), new Uint8Array([0x17, 0x03, 0x03, (pt.length >> 8) & 0xff, pt.length & 0xff]));
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: concat(impIv, expNonce), additionalData: aad, tagLength: 128 }, key, pt));
    return tlsRecord(0x17, 0x0303, concat(expNonce, ct));
  };

  const sapReqExi = fromHex('8000f3ab9371d34b9b79d39ba321d34b9b79d189a98989c1d1699181d22218010000040040');
  const sapResExi = fromHex('80400040');
  const pduReq = new Uint8Array([0x01, 0xfe, 0x80, 0x01, ...u32BE(sapReqExi.length), ...sapReqExi]);
  const pduRes = new Uint8Array([0x01, 0xfe, 0x80, 0x01, ...u32BE(sapResExi.length), ...sapResExi]);

  const cFlight = concat(buildClientHello(clientRandom, cs), tlsRecord(0x14, 0x0303, new Uint8Array([1])), await encGcm(cKey, cIv, 0n, pduReq));
  const sFlight = concat(buildServerHello(serverRandom, cs), tlsRecord(0x14, 0x0303, new Uint8Array([1])), await encGcm(sKey, sIv, 0n, pduRes));

  const ab = wrapPcapLoopback([
    { sec: 1, usec: 0, sport: 50000, dport: 15118, seq: 1, data: cFlight.subarray(0, 50) },
    { sec: 1, usec: 1000, sport: 15118, dport: 50000, seq: 1, data: sFlight.subarray(0, 50) },
    { sec: 1, usec: 2000, sport: 50000, dport: 15118, seq: 51, data: cFlight.subarray(50) },
    { sec: 1, usec: 3000, sport: 15118, dport: 50000, seq: 51, data: sFlight.subarray(50) },
  ]);

  const keyLogText = `CLIENT_RANDOM ${toHex(clientRandom)} ${toHex(masterSecret)}\n`;
  const res = await analyzePcapBufferAsync(ab, 'tls12_gcm.pcap', grammars, { keyLogText });
  assert.equal(res.tls.decrypted, true);
  assert.equal(res.tls.version, 'TLS 1.2');
  assert.equal(res.tls.decryptedV2gtpCount, 2);
  assert.ok(res.messages.some((m) => m.name === 'SupportedAppProtocolReq'));
  assert.ok(res.messages.some((m) => m.name === 'SupportedAppProtocolRes'));
  assert.equal(res.warning, undefined);
});

test('decrypts TLS 1.2 AES-128-CBC-SHA256 (MAC-then-Encrypt and EtM) into decoded SAP messages', async () => {
  for (const useEtM of [false, true]) {
    const clientRandom = fromHex((useEtM ? '11' : '21').repeat(32));
    const serverRandom = fromHex((useEtM ? '12' : '22').repeat(32));
    const masterSecret = fromHex((useEtM ? '13' : '23').repeat(48));
    const cs = 0xc023; // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    const kb = await tls12Prf(subtle, masterSecret, 'key expansion', concat(serverRandom, clientRandom), 128, 'SHA-256');
    const cMac = await subtle.importKey('raw', kb.subarray(0, 32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sMac = await subtle.importKey('raw', kb.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const cKey = await subtle.importKey('raw', kb.subarray(64, 80), 'AES-CBC', false, ['encrypt']);
    const sKey = await subtle.importKey('raw', kb.subarray(80, 96), 'AES-CBC', false, ['encrypt']);

    const encCbc = async (aesKey, macKey, ivByte, seq, pt) => {
      const iv = new Uint8Array(16).fill(ivByte);
      if (useEtM) {
        // TLS padding byte p = padLen - 1 (deliberately different from PKCS#7!)
        const padLen = 16 - (pt.length % 16);
        const pad = new Uint8Array(padLen).fill(padLen - 1);
        const padded = concat(pt, pad);
        // Encrypt exact block count using Web Crypto (discard extra PKCS#7 block)
        const ctFull = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, padded));
        const ct = ctFull.subarray(0, padded.length);
        const encPart = concat(iv, ct);
        const macIn = concat(u64BE(seq), new Uint8Array([0x17, 0x03, 0x03, (encPart.length >> 8) & 0xff, encPart.length & 0xff]), encPart);
        const mac = new Uint8Array(await subtle.sign('HMAC', macKey, macIn));
        return tlsRecord(0x17, 0x0303, concat(encPart, mac));
      }
      const macIn = concat(u64BE(seq), new Uint8Array([0x17, 0x03, 0x03, (pt.length >> 8) & 0xff, pt.length & 0xff]), pt);
      const mac = new Uint8Array(await subtle.sign('HMAC', macKey, macIn));
      const inner = concat(pt, mac);
      const padLen = 16 - (inner.length % 16);
      const pad = new Uint8Array(padLen).fill(padLen - 1);
      const padded = concat(inner, pad);
      const ctFull = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, padded));
      const ct = ctFull.subarray(0, padded.length);
      return tlsRecord(0x17, 0x0303, concat(iv, ct));
    };

    const sapResExi = fromHex('80400040');
    const pduRes = new Uint8Array([0x01, 0xfe, 0x80, 0x01, ...u32BE(sapResExi.length), ...sapResExi]);
    const sapReqExi = fromHex('8000f3ab9371d34b9b79d39ba321d34b9b79d189a98989c1d1699181d22218010000040040');
    const pduReq = new Uint8Array([0x01, 0xfe, 0x80, 0x01, ...u32BE(sapReqExi.length), ...sapReqExi]);

    const exts = useEtM ? [0x00, 0x16, 0x00, 0x00] : [];
    const cFlight = concat(buildClientHello(clientRandom, cs), tlsRecord(0x14, 0x0303, new Uint8Array([1])), await encCbc(cKey, cMac, 0xaa, 0n, pduReq));
    const sFlight = concat(buildServerHello(serverRandom, cs, exts), tlsRecord(0x14, 0x0303, new Uint8Array([1])), await encCbc(sKey, sMac, 0xbb, 0n, pduRes));

    const ab = wrapPcapLoopback([
      { sec: 1, usec: 0, sport: 50001, dport: 15118, seq: 1, data: cFlight.subarray(0, 50) },
      { sec: 1, usec: 1000, sport: 15118, dport: 50001, seq: 1, data: sFlight.subarray(0, 50) },
      { sec: 1, usec: 2000, sport: 50001, dport: 15118, seq: 51, data: cFlight.subarray(50) },
      { sec: 1, usec: 3000, sport: 15118, dport: 50001, seq: 51, data: sFlight.subarray(50) },
    ]);

    const keyLogText = `CLIENT_RANDOM ${toHex(clientRandom)} ${toHex(masterSecret)}\n`;
    const res = await analyzePcapBufferAsync(ab, `tls12_cbc_${useEtM ? 'etm' : 'mte'}.pcap`, grammars, { keyLogText });
    assert.equal(res.tls.decrypted, true, `Expected CBC (${useEtM ? 'EtM' : 'MtE'}) decryption to succeed`);
    assert.equal(res.tls.decryptedV2gtpCount, 2);
    assert.ok(res.messages.some((m) => m.name === 'SupportedAppProtocolReq'));
    assert.ok(res.messages.some((m) => m.name === 'SupportedAppProtocolRes'));
  }
});

test('inspects TLS 1.3 handshake without keys and decrypts real ISO 15118-20 capture with key log or DSB', async (t) => {
  if (!fs.existsSync(SAMPLE_PCAP) || !fs.existsSync(SAMPLE_KEY)) {
    t.skip('Local TLS 1.3 sample capture not present');
    return;
  }
  const pcapBytes = fs.readFileSync(SAMPLE_PCAP);
  const ab = pcapBytes.buffer.slice(pcapBytes.byteOffset, pcapBytes.byteOffset + pcapBytes.byteLength);
  const keyText = fs.readFileSync(SAMPLE_KEY, 'utf8');

  // 1. Without keys: handshake inspection still works and warns clearly
  const noKeyRes = await analyzePcapBufferAsync(ab, path.basename(SAMPLE_PCAP), grammars);
  assert.equal(noKeyRes.tls.detected, true);
  assert.equal(noKeyRes.tls.decrypted, false);
  assert.equal(noKeyRes.tls.version, 'TLS 1.3');
  assert.equal(noKeyRes.tls.cipherName, 'TLS_AES_256_GCM_SHA384');
  assert.ok(noKeyRes.messages.some((m) => m.name === 'TLS_ClientHello'));
  assert.ok(noKeyRes.messages.some((m) => m.name === 'TLS_ServerHello'));
  assert.match(noKeyRes.warning, /TLS-encrypted V2G session detected/);

  // 2. With SSLKEYLOGFILE: all 38 V2GTP frames decrypt AND decode completely via ISO 15118-20 grammars
  const decRes = await analyzePcapBufferAsync(ab, path.basename(SAMPLE_PCAP), grammars, {
    keyLogText: keyText,
    keyLogName: path.basename(SAMPLE_KEY),
  });
  assert.equal(decRes.tls.decrypted, true);
  assert.equal(decRes.tls.decryptedV2gtpCount, 38);
  assert.equal(decRes.protocol_namespace, 'urn:iso:std:iso:15118:-20:DC');
  assert.equal(decRes.msg_types.V2GTP_Frame, undefined, 'Expected zero undecoded V2GTP_Frame rows');
  assert.equal(decRes.warning, undefined, 'Expected zero warnings once ISO 15118-20 grammars are loaded');
  assert.equal(decRes.msg_types.SupportedAppProtocolReq, 1);
  assert.equal(decRes.msg_types.SupportedAppProtocolRes, 1);
  assert.equal(decRes.msg_types.SessionSetupReq, 1);
  assert.equal(decRes.msg_types.AuthorizationSetupReq, 1);
  assert.equal(decRes.msg_types.ScheduleExchangeReq, 1);
  assert.equal(decRes.msg_types.DC_ChargeParameterDiscoveryReq, 1);
  assert.equal(decRes.msg_types.DC_CableCheckRes, 1);
  assert.equal(decRes.msg_types.DC_PreChargeRes, 1);
  assert.equal(decRes.msg_types.DC_ChargeLoopReq, 4);
  assert.equal(decRes.msg_types.DC_ChargeLoopRes, 4);
  assert.equal(decRes.msg_types.DC_WeldingDetectionRes, 1);
  assert.equal(decRes.msg_types.SessionStopRes, 1);
  assert.ok(decRes.messages.some((m) => m.name === 'TLS_Finished'));
  // Physical signal extraction from ISO 15118-20 RationalNumberType
  assert.equal(decRes.stats.EVSE_PresentVoltage_V.max, 400);
  assert.equal(decRes.stats.EVSE_PresentCurrent_A.max, 100);
  assert.equal(decRes.stats.CalcPowerPresent_kW.max, 40);
  assert.equal(decRes.stats.EV_PresentSOC_percent.min, 42);
  assert.equal(decRes.stats.EV_PresentSOC_percent.max, 80);
  assert.equal(decRes.stats.EVSE_MaxPower_kW.max, 150);

  // Full Wireshark-parity verification on SDP + TLS handshake dissection
  const sdpRes = decRes.messages.find((m) => m.name === 'SECCDiscoveryRes');
  assert.equal(sdpRes.v2g_params.SECC_IPAddress, '::1');

  const findTreeNode = (nodes, target, exact = false) => {
    for (const n of nodes || []) {
      if (exact ? n.name === target : n.name.startsWith(target)) return n;
      const hit = findTreeNode(n.children, target, exact);
      if (hit) return hit;
    }
    return null;
  };

  const chMsg = decRes.messages.find((m) => m.name === 'TLS_ClientHello');
  assert.equal(findTreeNode(chMsg.v2g_tree, 'SessionID', true).value.length, 64);
  assert.equal(findTreeNode(chMsg.v2g_tree, 'CipherSuites (').children.length, 3);
  assert.equal(findTreeNode(chMsg.v2g_tree, 'Extensions (').children.length, 9);
  assert.match(chMsg.v2g_params.KeyShare, /X25519MLKEM768/);
  assert.equal(findTreeNode(chMsg.v2g_tree, 'SignatureAlgorithms (').children.length, 20);

  const shMsg = decRes.messages.find((m) => m.name === 'TLS_ServerHello');
  assert.match(shMsg.v2g_params.KeyShare, /X25519MLKEM768/);

  const crMsg = decRes.messages.find((m) => m.name === 'TLS_CertificateRequest');
  assert.equal(crMsg.v2g_params.SignatureAlgorithmsCount, '20');

  const seccCert = decRes.messages.find((m) => m.name === 'TLS_Certificate' && m.direction === 'EVSE -> EV');
  assert.equal(seccCert.v2g_params.CertificateCount, '2');
  assert.match(seccCert.v2g_params.Subject, /CN=SECC/);
  assert.match(seccCert.v2g_params.Issuer, /CN=V2G-Root-CA/);

  const evccCert = decRes.messages.find((m) => m.name === 'TLS_Certificate' && m.direction === 'EV -> EVSE');
  assert.equal(evccCert.v2g_params.CertificateCount, '2');
  assert.match(evccCert.v2g_params.Subject, /CN=EVCC/);
  assert.match(evccCert.v2g_params.Issuer, /CN=V2G-Root-CA/);

  const cvMsg = decRes.messages.find((m) => m.name === 'TLS_CertificateVerify' && m.direction === 'EVSE -> EV');
  assert.match(cvMsg.v2g_params.SignatureAlgorithm, /rsa_pss_rsae_sha256/);

  const finServer = decRes.messages.find((m) => m.name === 'TLS_Finished' && m.direction === 'EVSE -> EV');
  assert.equal(finServer.v2g_params.VerifyData, '340abbd92a77c15daa439baa62dfd40889cc73eca38545e34b5df8a98e0d1e54ba8b467952d86a520a2227310fbf4b63');
  const finClient = decRes.messages.find((m) => m.name === 'TLS_Finished' && m.direction === 'EV -> EVSE');
  assert.equal(finClient.v2g_params.VerifyData, '05e4752f480bc4c501402ee7bbc99a56d791bbbd3567b80a294e46b34ce9ad5e0459abd576b3801ec8e67ab4e4dd69dd');

  const nsts = decRes.messages.filter((m) => m.name === 'TLS_NewSessionTicket');
  assert.equal(nsts.length, 2);
  assert.equal(nsts[0].v2g_params.TicketNonce, '0000000000000000');
  assert.match(nsts[0].v2g_params.TicketAgeAdd, /^1657732130 /);
  assert.equal(nsts[0].v2g_params.TicketLength, '1056 bytes');
  assert.equal(nsts[1].v2g_params.TicketNonce, '0000000000000001');
  assert.match(nsts[1].v2g_params.TicketAgeAdd, /^4120382819 /);

  // Frame 61 Power=40000 triggers xs:short range diagnostic warning
  assert.ok(decRes.faults.some((f) => f.type === 'SCHEMA_RANGE_OVERFLOW' && f.frame === 61));

  // Full Wireshark protocol stack layers on Frame 33 (ServiceDiscoveryReq)
  const f33 = decRes.messages.find((m) => m.frame === 33);
  assert.equal(f33.name, 'ServiceDiscoveryReq');
  const layerNames = [...f33.packet_layers, ...f33.v2g_tree].map((n) => n.name);
  assert.ok(layerNames[0].startsWith('Frame 33: Packet, 124 bytes'));
  assert.equal(layerNames[1], 'Null/Loopback');
  assert.equal(layerNames[2], 'Internet Protocol Version 6, Src: ::1, Dst: ::1');
  assert.ok(layerNames[3].startsWith('Transmission Control Protocol, Src Port: 51285, Dst Port: 15118'));
  assert.equal(layerNames[4], 'Transport Layer Security');
  assert.equal(layerNames[5], 'V2G Transfer Protocol');
  assert.equal(layerNames[6], 'ServiceDiscoveryReq');
  assert.equal(f33.packet_layers[0].open, false); // collapsed by default
  assert.notEqual(f33.v2g_tree[1].open, false); // V2G message expanded by default

  // 3. With embedded PCAPNG DSB block (no separate keyLogText option)
  const dsbAb = appendDsbToPcapng(new Uint8Array(pcapBytes), keyText);
  const dsbRes = await analyzePcapBufferAsync(dsbAb, 'embedded_dsb.pcapng', grammars);
  assert.equal(dsbRes.tls.decrypted, true);
  assert.equal(dsbRes.tls.keySource, 'PCAPNG DSB');
  assert.equal(dsbRes.tls.decryptedV2gtpCount, 38);
  assert.equal(dsbRes.msg_types.V2GTP_Frame, undefined);
});
