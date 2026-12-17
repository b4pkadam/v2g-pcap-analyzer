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
const dinGrammar = JSON.parse(fs.readFileSync(path.join(root, 'grammars/din70121.grs.json'), 'utf8'));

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

test('decodes non-strict EXI capture (SAP + CurrentDemandRes + sentinel filtering)', () => {
  const evMac = '020000000001';
  const evseMac = '020000000002';
  const evIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const evseIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

  const sapReq = '8000EBAB9371D34B9B79D189A98989C1D191D191818999D26B9B3A232B30020000040040';
  const sapRes = '80400040';
  const cdValid = '80980204488CD115599DE210E00000002040C408703020C03400060E44452A544553542A303030310008';
  const cdSentinel = '80980204488CD115599DE210E00000002040C408703030C3FFFC0400060E44452A544553542A303030310008';

  let evSeq = 1000;
  let seccSeq = 2000;
  const evPkt = (hex) => {
    const f = buildIpv6TcpV2gtp(evseMac, evMac, evIp, evseIp, 49152, 15118, evSeq, hex);
    evSeq += 8 + hex.length / 2;
    return f;
  };
  const seccPkt = (hex) => {
    const f = buildIpv6TcpV2gtp(evMac, evseMac, evseIp, evIp, 15118, 49152, seccSeq, hex);
    seccSeq += 8 + hex.length / 2;
    return f;
  };

  const pkts = [
    { sec: 10, usec: 0,      bytes: evPkt(sapReq) },
    { sec: 10, usec: 20000,  bytes: seccPkt(sapRes) },
    { sec: 10, usec: 50000,  bytes: seccPkt(cdValid) },
    { sec: 10, usec: 100000, bytes: seccPkt(cdSentinel) },
  ];

  const res = analyzePcapBuffer(wrapPcap(pkts), 'non_strict_sample.pcap', { sap: sapGrammar, iso2: iso2Grammar });
  assert.equal(res.method, 'browser_exificient_exi');
  assert.equal(res.msg_count, 4);
  assert.equal(res.msg_types.V2GTP_Frame || 0, 0);
  assert.equal(res.messages[0].name, 'SupportedAppProtocolReq');
  assert.equal(res.messages[1].name, 'SupportedAppProtocolRes');
  assert.equal(res.messages[2].params.EVSE_PresentVoltage_V, 391);
  assert.equal(res.messages[2].params.EVSE_PresentCurrent_A, 1.3);
  assert.equal(res.messages[3].v2g_params.EVSEPresentCurrent, '32767 A');
  assert.equal(res.stats.EVSE_PresentCurrent_A.max, 1.3);
});

function buildIpv6UdpSdp(dstMac, srcMac, srcIp, dstIp, sport, dport, payloadType, bodyBytes) {
  const v2gtp = [0x01, 0xfe, ...u16BE(payloadType), ...u32BE(bodyBytes.length), ...bodyBytes];
  const udpLen = 8 + v2gtp.length;
  const udp = [...u16BE(sport), ...u16BE(dport), ...u16BE(udpLen), 0x00, 0x00, ...v2gtp];
  const ipv6 = [0x60, 0, 0, 0, ...u16BE(udpLen), 17, 64, ...srcIp, ...dstIp, ...udp];
  return [...fromHex(dstMac), ...fromHex(srcMac), 0x86, 0xdd, ...ipv6];
}

test('decodes SLAC + UDP SDP (TLS) + TLS warning when V2G is encrypted', () => {
  const evMac = '020000000001';
  const evseMac = '020000000002';
  const evIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const evseIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

  const slac = buildEthSlac('ffffffffffff', evMac, 0x6064, [0, 0, ...fromHex('1122334455667788')]);
  const sdpReq = buildIpv6UdpSdp('333300000001', evMac, evIp, [0xff, 0x02, ...Array(13).fill(0), 1], 49152, 15118, 0x9000, [0x00, 0x00]);
  const sdpRes = buildIpv6UdpSdp(evMac, evseMac, evseIp, evIp, 15118, 49152, 0x9001, [...evseIp, ...u16BE(61234), 0x00, 0x00]);

  const res = analyzePcapBuffer(wrapPcap([
    { sec: 1, usec: 0, bytes: slac },
    { sec: 1, usec: 10000, bytes: sdpReq },
    { sec: 1, usec: 20000, bytes: sdpRes },
  ]), 'tls_session.pcap', { sap: sapGrammar, iso2: iso2Grammar });

  assert.equal(res.msg_count, 3);
  assert.deepEqual(res.messages.map((m) => m.name), ['CM_SLAC_PARM.REQ', 'SECCDiscoveryReq', 'SECCDiscoveryRes']);
  assert.equal(res.messages[1].v2g_params.Security, '0x00 (TLS)');
  assert.equal(res.messages[2].v2g_params.SECC_Port, '61234');
  assert.match(res.warning, /TLS-encrypted V2G session detected/);
});

test('decodes DLT_NULL loopback capture (UDP SDP + SAP) without false-decoding non-ISO2 bodies', () => {
  const ip6Src = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const ip6Dst = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const wrapLoop = (l3) => [0x1e, 0x00, 0x00, 0x00, ...l3]; // macOS AF_INET6=30 DLT_NULL

  const sdpBody = [0x01, 0xfe, 0x90, 0x00, 0, 0, 0, 2, 0x10, 0x00];
  const udp = [...u16BE(50000), ...u16BE(15118), ...u16BE(8 + sdpBody.length), 0, 0, ...sdpBody];
  const pkt1 = wrapLoop([0x60, 0, 0, 0, ...u16BE(udp.length), 17, 64, ...ip6Src, ...ip6Dst, ...udp]);

  const dinSapReq = fromHex('8000DBAB9371D3234B71D1B981899189D191818991D26B9B3A232B30020000040001D75726E3A69736F3A31353131383A323A323031333A4D73674465660040000100880');
  const dinSapRes = fromHex('80400040'); // selects SchemaID=1 -> urn:din:70121:2012:MsgDef
  const dinBody = [0x01, 0xfe, 0x80, 0x01, 0, 0, 0, 4, 0x80, 0x98, 0x00, 0x00];

  const makeTcpLoop = (sport, dport, seq, bytes) => {
    const tcp = [...u16BE(sport), ...u16BE(dport), ...u32BE(seq), ...u32BE(1), 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0, ...bytes];
    return wrapLoop([0x60, 0, 0, 0, ...u16BE(tcp.length), 6, 64, ...ip6Src, ...ip6Dst, ...tcp]);
  };
  const v2gtpSapReq = [0x01, 0xfe, 0x80, 0x01, ...u32BE(dinSapReq.length), ...dinSapReq];
  const v2gtpSapRes = [0x01, 0xfe, 0x80, 0x01, ...u32BE(dinSapRes.length), ...dinSapRes];

  const pcapHeader = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32LE(65535), ...u32LE(0)]; // linkType=0 DLT_NULL
  const pkts = [
    { sec: 1, usec: 0, bytes: pkt1 },
    { sec: 1, usec: 1000, bytes: makeTcpLoop(50001, 15118, 100, v2gtpSapReq) },
    { sec: 1, usec: 2000, bytes: makeTcpLoop(15118, 50001, 200, v2gtpSapRes) },
    { sec: 1, usec: 3000, bytes: makeTcpLoop(50001, 15118, 100 + v2gtpSapReq.length, dinBody) },
  ];
  const out = [...pcapHeader];
  for (const p of pkts) out.push(...u32LE(p.sec), ...u32LE(p.usec), ...u32LE(p.bytes.length), ...u32LE(p.bytes.length), ...p.bytes);

  const res = analyzePcapBuffer(new Uint8Array(out).buffer, 'loop_din.pcap', { sap: sapGrammar, iso2: iso2Grammar });
  assert.equal(res.msg_count, 4);
  assert.deepEqual(res.messages.map((m) => m.name), ['SECCDiscoveryReq', 'SupportedAppProtocolReq', 'SupportedAppProtocolRes', 'V2GTP_Frame']);
  assert.match(res.warning, /urn:din:70121:2012:MsgDef/);
});

test('decodes DIN SPEC 70121 (SAP + ContractAuthentication + ChargeParameterDiscovery + CurrentDemand)', () => {
  const evMac = '020000000001';
  const evseMac = '020000000002';
  const evIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const evseIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

  const sapReq = '8000dbab9371d3234b71d1b981899189d191818991d26b9b3a232b30020000080001d75726e3a69736f3a31353131383a323a323031333a4d73674465660040000080880';
  const sapRes = '80400080';
  const setupReq = '809a02000000000000000011d01808000000000400';
  const paySelReq = '809a020dfc5358fd1ad04f11b2001280';
  const authReq = '809a020dfc5358fd1ad04f10b8';
  const authRes = '809a020dfc5358fd1ad04f10c00000';
  const cpdReq = '809a020dfc5358fd1ad04f107191400780c0c25804460a1e806400';
  const cpdRes = '809a020dfc5358fd1ad04f108000000400200004051828342180c55040800001818640088c143d00c0c0c0000c1432004460600a20';
  const preReq = '809a020dfc5358fd1ad04f1151400780c142400c0c0c0080';
  const preRes = '809a020dfc5358fd1ad04f116000408000018284801800';
  const cdReq = '809a020dfc5358fd1ad04f10d1400a80c0c190821828480180';
  const cdRes = '809a020dfc5358fd1ad04f10e00040800001828480181818320000c0';

  let evSeq = 1000;
  let seccSeq = 2000;
  const evPkt = (hex) => {
    const f = buildIpv6TcpV2gtp(evseMac, evMac, evIp, evseIp, 49152, 15118, evSeq, hex);
    evSeq += 8 + hex.length / 2;
    return f;
  };
  const seccPkt = (hex) => {
    const f = buildIpv6TcpV2gtp(evMac, evseMac, evseIp, evIp, 15118, 49152, seccSeq, hex);
    seccSeq += 8 + hex.length / 2;
    return f;
  };

  const pkts = [
    { sec: 10, usec: 0,      bytes: evPkt(sapReq) },
    { sec: 10, usec: 10000,  bytes: seccPkt(sapRes) },
    { sec: 10, usec: 20000,  bytes: evPkt(setupReq) },
    { sec: 10, usec: 30000,  bytes: evPkt(paySelReq) },
    { sec: 10, usec: 40000,  bytes: evPkt(authReq) },
    { sec: 10, usec: 50000,  bytes: seccPkt(authRes) },
    { sec: 10, usec: 60000,  bytes: evPkt(cpdReq) },
    { sec: 10, usec: 70000,  bytes: seccPkt(cpdRes) },
    { sec: 10, usec: 80000,  bytes: evPkt(preReq) },
    { sec: 10, usec: 90000,  bytes: seccPkt(preRes) },
    { sec: 10, usec: 100000, bytes: evPkt(cdReq) },
    { sec: 10, usec: 110000, bytes: seccPkt(cdRes) },
  ];

  const res = analyzePcapBuffer(wrapPcap(pkts), 'din70121_session.pcap', {
    sap: sapGrammar,
    iso2: iso2Grammar,
    din70121: dinGrammar,
  });

  assert.equal(res.method, 'browser_exificient_exi');
  assert.equal(res.warning || '', '');
  assert.equal(res.msg_count, 12);
  assert.equal(res.msg_types.V2GTP_Frame || 0, 0);
  assert.deepEqual(
    res.messages.map((m) => m.name),
    [
      'SupportedAppProtocolReq',
      'SupportedAppProtocolRes',
      'SessionSetupReq',
      'ServicePaymentSelectionReq',
      'ContractAuthenticationReq',
      'ContractAuthenticationRes',
      'ChargeParameterDiscoveryReq',
      'ChargeParameterDiscoveryRes',
      'PreChargeReq',
      'PreChargeRes',
      'CurrentDemandReq',
      'CurrentDemandRes',
    ],
  );
  assert.equal(res.messages[3].stage, 'ServiceDiscovery');
  assert.equal(res.messages[3].v2g_params.SelectedPaymentOption, 'ExternalPayment');
  assert.equal(res.messages[5].v2g_params.EVSEProcessing, 'Finished');
  assert.equal(res.messages[6].params.EV_MaxCurrent_A, 150);
  assert.equal(res.messages[6].params.EV_MaxVoltage_V, 500);
  assert.equal(res.messages[7].params.EVSE_MaxCurrent_A, 200);
  assert.equal(res.messages[7].params.EVSE_MaxVoltage_V, 500);
  assert.equal(res.messages[7].v2g_params.EVSEIsolationStatus, 'Valid');
  assert.equal(res.messages[9].params.EVSE_PresentVoltage_V, 400);
  assert.equal(res.messages[11].params.EVSE_PresentVoltage_V, 400);
  assert.equal(res.messages[11].params.EVSE_PresentCurrent_A, 100);
  assert.equal(res.messages[11].params.CalcPowerPresent_kW, 40);
  assert.equal(res.messages[11].schema, 'urn:din:70121:2012:MsgDef');
});

test('preserves V2G stage boundaries when trailing HomePlug keepalives occur after V2G stages', () => {
  const evMac = '020000000001';
  const evseMac = '020000000002';
  const evIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const evseIp = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
  const sapHex = '80075D5C9B8E9A5CDBCE8C4D4C4C4E0E8C8E8C8C0C4CCE935CD9D119598040001040';
  const setupHex = '809802013A0C040000000002';
  const preHex = '80981022446688AACCEF112F0552050D8040';

  let evSeq = 1000;
  const addEvTcp = (hex) => {
    const f = buildIpv6TcpV2gtp(evseMac, evMac, evIp, evseIp, 49152, 15118, evSeq, hex);
    evSeq += 8 + hex.length / 2;
    return f;
  };

  const pkts = [
    { sec: 1, usec: 0,      bytes: buildEthSlac('ffffffffffff', evMac, 0x6064, [0, 0, ...fromHex('1122334455667788')]) },
    { sec: 2, usec: 0,      bytes: addEvTcp(sapHex) },
    { sec: 3, usec: 0,      bytes: addEvTcp(setupHex) },
    { sec: 5, usec: 0,      bytes: addEvTcp(preHex) },
    { sec: 12, usec: 0,     bytes: buildEthSlac(evMac, evseMac, 0xa000, [0, 0]) },
  ];

  const res = analyzePcapBuffer(wrapPcap(pkts), 'slac_keepalive.pcap', { sap: sapGrammar, iso2: iso2Grammar });
  const byName = Object.fromEntries(res.stages.map((s) => [s.name, s]));
  assert.equal(byName.SLAC.start, 0);
  assert.equal(byName.SLAC.end, 0);
  assert.equal(byName.SessionSetup.start, 1);
  assert.equal(byName.SessionSetup.end, 2);
  assert.equal(byName.PreCharge.start, 4);
  assert.equal(byName.PreCharge.end, 4);
});
