import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { analyzePcapBuffer } from '../src/analyzer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const sapGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/sap.grs.json'), 'utf8'));
const iso2Grammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/iso2.grs.json'), 'utf8'));

function u16LE(n) { return [n & 0xff, (n >> 8) & 0xff]; }
function u16BE(n) { return [(n >> 8) & 0xff, n & 0xff]; }
function u32LE(n) { return [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]; }
function u32BE(n) { return [(n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]; }
function fromHex(hex) { return [...hex.match(/.{2}/g)].map((b) => parseInt(b, 16)); }

function buildEthSlac(dstHex, srcHex, mmtype, bodyBytes) {
  const frame = [
    ...fromHex(dstHex), ...fromHex(srcHex), 0x88, 0xe1,
    0x01, ...u16LE(mmtype), 0x00, 0x00,
    ...bodyBytes,
  ];
  while (frame.length < 60) frame.push(0);
  return frame;
}

function buildIpv6TcpV2gtp(dstMac, srcMac, srcIp, dstIp, sport, dport, seq, exiHex) {
  const exi = fromHex(exiHex);
  const v2gtp = [0x01, 0xfe, 0x80, 0x01, ...u32BE(exi.length), ...exi];
  const tcpLen = 20 + v2gtp.length;
  const tcp = [
    ...u16BE(sport), ...u16BE(dport),
    ...u32BE(seq), ...u32BE(1),
    0x50, 0x18, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00,
    ...v2gtp,
  ];
  const ipv6 = [
    0x60, 0x00, 0x00, 0x00,
    ...u16BE(tcpLen), 0x06, 0x40,
    ...srcIp, ...dstIp,
    ...tcp,
  ];
  return [...fromHex(dstMac), ...fromHex(srcMac), 0x86, 0xdd, ...ipv6];
}

function wrapPcap(packetsWithTsUs) {
  const out = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    ...u32LE(65535), ...u32LE(1),
  ];
  for (const { sec, usec, bytes } of packetsWithTsUs) {
    out.push(...u32LE(sec), ...u32LE(usec), ...u32LE(bytes.length), ...u32LE(bytes.length), ...bytes);
  }
  return new Uint8Array(out).buffer;
}

function wrapPcapngSinglePacket(frameBytes) {
  // SHB + IDB + EPB
  const shb = [...u32LE(0x0a0d0d0a), ...u32LE(28), ...u32LE(0x1a2b3c4d), 1, 0, 0, 0, ...Array(8).fill(0xff), ...u32LE(28)];
  const idb = [...u32LE(0x00000001), ...u32LE(20), 1, 0, 0, 0, ...u32LE(65535), ...u32LE(20)];
  const pad = (4 - (frameBytes.length % 4)) % 4;
  const epbLen = 32 + frameBytes.length + pad;
  const epb = [
    ...u32LE(0x00000006), ...u32LE(epbLen), ...u32LE(0),
    ...u32LE(0), ...u32LE(0), ...u32LE(frameBytes.length), ...u32LE(frameBytes.length),
    ...frameBytes, ...Array(pad).fill(0), ...u32LE(epbLen),
  ];
  return new Uint8Array([...shb, ...idb, ...epb]).buffer;
}

test('decodes combined SLAC + SAP + ISO 15118-2 V2G PCAP in browser JS', () => {
  const evMac = '020000000001';
  const evseMac = '020000000002';
  const bcast = 'ffffffffffff';
  const runId = fromHex('1122334455667788');
  const evIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const evseIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

  const sapHex = '80075D5C9B8E9A5CDBCE8C4D4C4C4E0E8C8E8C8C0C4CCE935CD9D119598040001040';
  const setupHex = '809802013A0C040000000002';
  const cpdHex = '80981022446688AACCEF11136E0A9B32006E1E8070';
  const preHex = '80981022446688AACCEF112F0552050D8040';
  const cdResHex = '80981022446688AACCEF111C000022E12006D8C830F44452A4142432A453132333435008';

  let evSeq = 1000;
  let seccSeq = 2000;
  const addEvTcp = (hex) => {
    const f = buildIpv6TcpV2gtp(evseMac, evMac, evIp, evseIp, 49152, 15118, evSeq, hex);
    evSeq += 8 + hex.length / 2;
    return f;
  };
  const addSeccTcp = (hex) => {
    const f = buildIpv6TcpV2gtp(evMac, evseMac, evseIp, evIp, 15118, 49152, seccSeq, hex);
    seccSeq += 8 + hex.length / 2;
    return f;
  };

  const pkts = [
    { sec: 100, usec: 0,      bytes: buildEthSlac(bcast, evMac, 0x6064, [0, 0, ...runId]) },
    { sec: 100, usec: 20000,  bytes: buildEthSlac(evMac, evseMac, 0x6065, [...fromHex(bcast), 10, 6, 1, ...fromHex(evMac), 0, 0, ...runId]) },
    { sec: 100, usec: 50000,  bytes: buildEthSlac(evseMac, evseMac, 0x6086, [...fromHex(evMac), 4, 0, 20, 22, 24, 26]) },
    { sec: 100, usec: 120000, bytes: buildEthSlac(evMac, evseMac, 0x607d, [0, 0, ...u16LE(0x56), ...Array(17).fill(0xaa), ...fromHex(evMac), ...Array(17).fill(0xbb), ...fromHex(evseMac), ...runId, ...Array(8).fill(0), ...Array(7).fill(0x33), 0, ...Array(16).fill(0x44)]) },
    { sec: 100, usec: 300000, bytes: addEvTcp(sapHex) },
    { sec: 100, usec: 350000, bytes: addEvTcp(setupHex) },
    { sec: 100, usec: 450000, bytes: addEvTcp(cpdHex) },
    { sec: 100, usec: 600000, bytes: addEvTcp(preHex) },
    { sec: 100, usec: 900000, bytes: addSeccTcp(cdResHex) },
  ];

  const res = analyzePcapBuffer(wrapPcap(pkts), 'combined_slac_v2g.pcap', { sap: sapGrammar, iso2: iso2Grammar });

  assert.equal(res.method, 'browser_exificient_slac');
  assert.equal(res.msg_count, 9);
  assert.deepEqual(
    res.messages.map((m) => m.name),
    [
      'CM_SLAC_PARM.REQ',
      'CM_SLAC_PARM.CNF',
      'CM_ATTEN_PROFILE.IND',
      'CM_SLAC_MATCH.CNF',
      'SupportedAppProtocolReq',
      'SessionSetupReq',
      'ChargeParameterDiscoveryReq',
      'PreChargeReq',
      'CurrentDemandRes',
    ],
  );

  // Verify SLAC decoding & attenuation signal
  assert.equal(res.stages[0].name, 'SLAC');
  assert.equal(res.messages[0].v2g_params.RunID, '11:22:33:44:55:66:77:88');
  assert.equal(res.messages[3].v2g_params.NID, '33:33:33:33:33:33:33');
  assert.equal(res.signals.SLAC_AvgAttenuation_dB[0].value, 23);

  // Verify V2G SAP + ISO 15118-2 EXI decoding + signals
  assert.equal(res.messages[4].v2g_params.ProtocolNamespace, 'urn:iso:15118:2:2013:MsgDef');
  assert.equal(res.messages[5].v2g_params.EVCCID, '020000000001');
  assert.equal(res.messages[6].params.EV_MaxVoltage_V, 500);
  assert.equal(res.messages[6].params.EV_MaxCurrent_A, 200);
  assert.equal(res.messages[7].params.EV_TargetVoltage_V, 400);
  assert.equal(res.messages[7].params.EV_RESS_SOC_percent, 42);
  assert.equal(res.messages[8].params.EVSE_PresentVoltage_V, 400);
  assert.equal(res.messages[8].params.EVSE_PresentCurrent_A, 100);
  assert.equal(res.messages[8].params.CalcPowerPresent_kW, 40);
  assert.equal(res.messages[8].v2g_params.EVSEID, 'DE*ABC*E12345');

  // Verify V2G header & body byte_range offsets for hex hover highlighting
  assert.deepEqual(res.messages[7].v2g_tree[0].byte_range, [0, 8]);
  assert.ok(res.messages[7].v2g_tree[1].byte_range[0] >= 8);
});

test('decodes PCAPNG container with SLAC frame', () => {
  const slacFrame = buildEthSlac('ffffffffffff', '020000000001', 0x6064, [0, 0, ...fromHex('aabbccddeeff0011')]);
  const res = analyzePcapBuffer(wrapPcapngSinglePacket(slacFrame), 'trace.pcapng', { sap: sapGrammar, iso2: iso2Grammar });
  assert.equal(res.method, 'browser_slac');
  assert.equal(res.msg_count, 1);
  assert.equal(res.messages[0].name, 'CM_SLAC_PARM.REQ');
  assert.equal(res.messages[0].v2g_params.RunID, 'aa:bb:cc:dd:ee:ff:00:11');
});

test('decodes real-world non-strict EXI capture (Honda SLAC + SAP + ISO 15118-2)', () => {
  const realPcapPath = path.resolve(root, '..', '2026-05-20_16-46-12_Honda_IOP_VehicleTesting_CustomCurrentDemandTestCaseRampDown_001.pcap');
  if (!fs.existsSync(realPcapPath)) return;
  const buf = fs.readFileSync(realPcapPath);
  const res = analyzePcapBuffer(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), 'honda.pcap', { sap: sapGrammar, iso2: iso2Grammar });
  assert.equal(res.method, 'browser_exificient_slac');
  assert.equal(res.msg_count, 462);
  assert.equal(res.msg_types.V2GTP_Frame || 0, 0);
  assert.equal(res.msg_types.SupportedAppProtocolReq, 1);
  assert.equal(res.msg_types.SupportedAppProtocolRes, 1);
  assert.equal(res.msg_types.CurrentDemandReq, 100);
  assert.equal(res.msg_types.CurrentDemandRes, 100);
  assert.equal(res.stats.EVSE_PresentVoltage_V.max, 391);
  assert.equal(res.stats.EVSE_PresentCurrent_A.max, 1.3);
});
