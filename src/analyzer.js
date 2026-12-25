/**
 * End-to-end static PCAP/PCAPNG analyzer orchestrator for browser execution.
 * Combines pcapParser + netV2gtp + slacDecoder + BrowserV2gDecoder + stage/fault/energy analytics.
 */

import { parseCaptureFile } from './pcapParser.js?v=18';
import { extractProtocolFrames } from './netV2gtp.js?v=18';
import { decodeSlacFrames } from './slacDecoder.js?v=18';
import { BrowserV2gDecoder, determineMsgStage } from './v2gExiDecoder.js?v=18';
import { parseTlsKeyLog, mergeTlsKeyLogs, hasAnyTlsKeys } from './tlsKeyLog.js?v=18';
import { processTlsStreams } from './tlsDecryptor.js?v=18';
import { buildPacketLayerNodes } from './packetLayers.js?v=18';

export const SIGNAL_METADATA = {
  EVSE_PresentVoltage_V:   { unit: 'V',  cat: 'EVSE Physical', desc: 'EVSE actual output voltage' },
  EVSE_PresentCurrent_A:   { unit: 'A',  cat: 'EVSE Physical', desc: 'EVSE actual output current' },
  EV_TargetVoltage_V:      { unit: 'V',  cat: 'EV Request',    desc: 'EV requested target voltage' },
  EV_TargetCurrent_A:      { unit: 'A',  cat: 'EV Request',    desc: 'EV requested target current' },
  EVSE_MaxVoltage_V:       { unit: 'V',  cat: 'EVSE Limits',   desc: 'EVSE maximum voltage limit' },
  EVSE_MaxCurrent_A:       { unit: 'A',  cat: 'EVSE Limits',   desc: 'EVSE maximum current limit' },
  EV_MaxVoltage_V:         { unit: 'V',  cat: 'EV Limits',     desc: 'EV maximum voltage limit' },
  EV_MaxCurrent_A:         { unit: 'A',  cat: 'EV Limits',     desc: 'EV maximum current limit' },
  EV_PresentSOC_percent:   { unit: '%',  cat: 'EV Battery',    desc: 'EV battery state of charge' },
  EV_RESS_SOC_percent:     { unit: '%',  cat: 'EV Battery',    desc: 'EV RESS state of charge' },
  CalcPowerPresent_kW:     { unit: 'kW', cat: 'Power',         desc: 'Actual charging power delivered' },
  CalcPowerTarget_kW:      { unit: 'kW', cat: 'Power',         desc: 'Target charging power requested' },
  EVSE_MaxPower_kW:        { unit: 'kW', cat: 'Power Limits',  desc: 'EVSE maximum power limit' },
  EV_MaxPower_kW:          { unit: 'kW', cat: 'Power Limits',  desc: 'EV maximum power limit' },
  V2GTP_PayloadSize_bytes: { unit: 'B',  cat: 'Protocol',      desc: 'V2GTP payload length' },
  SLAC_AvgAttenuation_dB:  { unit: 'dB', cat: 'SLAC RF Link',  desc: 'Mean HomePlug GreenPHY carrier attenuation' },
};

function detectProtocolStages(messages) {
  if (!messages.length) return [];
  let stageOrder = [
    ['SessionSetup', ['SECCDiscovery', 'SupportedAppProtocol', 'SessionSetup']],
    ['ServiceDiscovery', ['ServiceDiscovery', 'ServiceDetail', 'ServiceSelection', 'ServicePaymentSelection', 'PaymentServiceSelection']],
    ['ChargeParameter', ['PaymentDetails', 'ContractAuthentication', 'Authorization', 'Certificate', 'ChargeParameterDiscovery', 'ScheduleExchange']],
    ['CableCheck', ['CableCheck']],
    ['PreCharge', ['PreCharge']],
    ['CurrentDemand', ['PowerDelivery', 'CurrentDemand', 'ChargeLoop', 'ChargingStatus', 'MeteringReceipt']],
    ['SessionStop', ['WeldingDetection', 'SessionStop']],
  ];

  const hasTls = messages.some((m) => determineMsgStage(m.name) === 'TLS');
  if (hasTls) {
    stageOrder = [
      ['TLS', ['TLS_']],
      ...stageOrder,
    ];
  }

  const hasSlac = messages.some((m) => determineMsgStage(m.name) === 'SLAC');
  if (hasSlac) {
    stageOrder = [
      ['SLAC', ['CM_SLAC', 'CM_ATTEN', 'CM_START_ATTEN', 'CM_MNBC', 'CM_VALIDATE', 'CM_SET_KEY', 'HOMEPLUG']],
      ...stageOrder,
    ];
  }

  const stageTimes = {};
  let firstV2gTs = null;
  let lastV2gTs = null;
  for (const m of messages) {
    for (const [stName, kws] of stageOrder) {
      if (kws.some((kw) => m.name.includes(kw))) {
        (stageTimes[stName] ||= []).push(m.ts);
        if (stName !== 'SLAC') {
          if (firstV2gTs === null || m.ts < firstV2gTs) firstV2gTs = m.ts;
          if (lastV2gTs === null || m.ts > lastV2gTs) lastV2gTs = m.ts;
        }
        break;
      }
    }
  }

  const stages = [];
  let prevEnd = messages[0].ts;
  for (const [stName] of stageOrder) {
    const allTimes = stageTimes[stName] || [];
    if (!allTimes.length) {
      stages.push({
        name: stName,
        start: Number(prevEnd.toFixed(4)),
        end: Number(prevEnd.toFixed(4)),
        duration: 0,
        msg_count: 0,
      });
      continue;
    }
    // Exclude post-V2G background HomePlug keepalive MMEs from stretching the SLAC stage over V2G stages
    let useTimes = allTimes;
    if (stName === 'SLAC' && firstV2gTs !== null) {
      const preV2g = allTimes.filter((t) => t <= firstV2gTs);
      if (preV2g.length) useTimes = preV2g;
    }
    const rawMin = Math.min(...useTimes);
    const rawMax = Math.max(...useTimes);
    const start = Number(Math.max(rawMin, prevEnd).toFixed(4));
    const end = Number(Math.max(rawMax, start).toFixed(4));
    stages.push({
      name: stName,
      start,
      end,
      duration: Number((end - start).toFixed(4)),
      msg_count: allTimes.length,
    });
    prevEnd = end;
  }

  const sessionEnd = lastV2gTs !== null ? lastV2gTs : messages[messages.length - 1].ts;
  for (let i = stages.length - 1; i >= 0; i -= 1) {
    if (stages[i].msg_count > 0) {
      if (stages[i].end < sessionEnd) {
        stages[i].end = Number(sessionEnd.toFixed(4));
        stages[i].duration = Number((stages[i].end - stages[i].start).toFixed(4));
      }
      break;
    }
  }
  return stages;
}

function detectFaults(messages, signals, stages) {
  const faults = [];
  const pendingReq = {};

  for (const m of messages) {
    const name = m.name;
    if (name.endsWith('Req')) {
      pendingReq[name.slice(0, -3)] = m;
    } else if (name.endsWith('.REQ')) {
      pendingReq[name.slice(0, -4)] = m;
    } else if (name.endsWith('Res') || name.endsWith('.CNF')) {
      const base = name.endsWith('.CNF') ? name.slice(0, -4) : name.slice(0, -3);
      const req = pendingReq[base];
      delete pendingReq[base];
      if (req) {
        const dtMs = (m.ts - req.ts) * 1000;
        if (dtMs > 1500) {
          faults.push({
            severity: 'CRITICAL',
            type: 'TIMEOUT_VIOLATION',
            time: Number(m.ts.toFixed(4)),
            frame: m.frame,
            description: `${name} responded after ${dtMs.toFixed(1)}ms (exceeds 1500ms timeout)`,
          });
        } else if (dtMs > 250) {
          faults.push({
            severity: 'WARNING',
            type: 'HIGH_LATENCY',
            time: Number(m.ts.toFixed(4)),
            frame: m.frame,
            description: `${name} response latency ${dtMs.toFixed(1)}ms exceeds 250ms threshold`,
          });
        }
      }
    }

    if (m.v2g_params?.ResponseCode && String(m.v2g_params.ResponseCode).startsWith('FAILED')) {
      faults.push({
        severity: 'CRITICAL',
        type: 'RESPONSE_CODE_FAILURE',
        time: m.ts,
        frame: m.frame,
        description: `${name} returned ResponseCode=${m.v2g_params.ResponseCode}`,
      });
    }
    if (m.v2g_params?._SchemaNote) {
      faults.push({
        severity: 'WARNING',
        type: 'SCHEMA_RANGE_OVERFLOW',
        time: m.ts,
        frame: m.frame,
        description: `${name}: ${m.v2g_params._SchemaNote} (signed 16-bit dissectors like Wireshark wrap this value)`,
      });
    }
  }

  const stageCounts = Object.fromEntries(stages.map((s) => [s.name, s.msg_count]));
  if ((stageCounts.CurrentDemand || 0) > 0 && (stageCounts.PreCharge || 0) === 0) {
    faults.push({
      severity: 'CRITICAL',
      type: 'SEQUENCE_ERROR',
      time: 0,
      frame: 0,
      description: 'CurrentDemand started without PreCharge stage completion (Safety violation)',
    });
  }
  return faults;
}

function calculateEnergyKwh(signals) {
  const pts = signals.CalcPowerPresent_kW || [];
  if (pts.length < 2) return 0;
  let kwh = 0;
  for (let i = 0; i < pts.length - 1; i += 1) {
    const dt = pts[i + 1].ts - pts[i].ts;
    if (dt > 0 && dt < 5) {
      kwh += 0.5 * (pts[i].value + pts[i + 1].value) * (dt / 3600);
    }
  }
  return Math.max(0, kwh);
}

function calculateStats(signals) {
  const stats = {};
  for (const [name, pts] of Object.entries(signals)) {
    if (!pts.length) continue;
    const vals = pts.map((p) => p.value);
    stats[name] = {
      min: Number(Math.min(...vals).toFixed(3)),
      max: Number(Math.max(...vals).toFixed(3)),
      mean: Number((vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(3)),
      count: vals.length,
    };
  }
  return stats;
}

function finalizeAnalysis({
  filename,
  grammars,
  slacRawFrames,
  v2gtpFrames,
  hasTlsRecords,
  tlsResult = null,
  rawPackets = null,
}) {
  const slacRes = decodeSlacFrames(slacRawFrames);

  const v2gDecoder = new BrowserV2gDecoder(
    grammars.sap || null,
    grammars.iso2 || null,
    grammars.din70121 || null,
    grammars.iso20Common || null,
    grammars.iso20Dc || null,
    grammars.iso20Ac || null,
  );
  const allV2gtp = tlsResult?.decryptedV2gtpFrames?.length
    ? [...v2gtpFrames, ...tlsResult.decryptedV2gtpFrames]
    : [...v2gtpFrames];
  const sortedV2gtp = allV2gtp.sort((a, b) => (a.tsRel - b.tsRel) || (a.frameNo - b.frameNo));

  // Decode V2GTP PDUs sequentially so SAP schema selection governs subsequent frames
  let offeredApps = [];
  let selectedSchemaId = '';
  let negotiatedNs = '';
  let sdpRequestsTls = false;
  let knownSeccPort = 0;
  const v2gMessages = [];

  const isDinNs = (ns) => ns.includes('din:70121') || ns.includes('15118:2:2010');
  const isIso2Ns = (ns) => ns.includes('15118:2:2013');
  const isIso20Ns = (ns) => ns.includes('15118:-20');

  for (const pdu of sortedV2gtp) {
    let decodeOpts = {};
    if (negotiatedNs) {
      if (isDinNs(negotiatedNs)) {
        decodeOpts = grammars.din70121
          ? { schemaHint: 'din70121' }
          : { skipReason: `Negotiated ${negotiatedNs} (DIN 70121 grammar not loaded)` };
      } else if (isIso2Ns(negotiatedNs)) {
        decodeOpts = grammars.iso2
          ? { schemaHint: 'iso2' }
          : { skipReason: `Negotiated ${negotiatedNs} (ISO 15118-2 grammar not loaded)` };
      } else if (isIso20Ns(negotiatedNs)) {
        const hasNeeded = pdu.payloadType === 0x8002
          ? !!grammars.iso20Common
          : pdu.payloadType === 0x8004
            ? !!grammars.iso20Dc
            : pdu.payloadType === 0x8003
              ? !!grammars.iso20Ac
              : (!!grammars.iso20Common || !!grammars.iso20Dc || !!grammars.iso20Ac);
        decodeOpts = hasNeeded
          ? { schemaHint: 'iso20' }
          : { skipReason: `Negotiated ${negotiatedNs} (ISO 15118-20 grammar for 0x${pdu.payloadType.toString(16)} not loaded)` };
      } else {
        decodeOpts = { skipReason: `Negotiated ${negotiatedNs} (not in static grammar bundle)` };
      }
    }
    const msg = v2gDecoder.decodeV2gtpPdu(pdu, decodeOpts);
    if (pdu.tlsLayer) msg._tlsLayer = pdu.tlsLayer;
    if (msg.direction === 'EV <-> EVSE' && knownSeccPort) {
      if (msg.dport === knownSeccPort) msg.direction = 'EV -> EVSE';
      else if (msg.sport === knownSeccPort) msg.direction = 'EVSE -> EV';
    }
    v2gMessages.push(msg);

    if (msg.name === 'SupportedAppProtocolReq') {
      if (Array.isArray(msg._appProtocols)) offeredApps = msg._appProtocols;
      else if (msg.v2g_params?.ProtocolNamespace) {
        offeredApps = [{ SchemaID: msg.v2g_params.SchemaID || '1', ProtocolNamespace: msg.v2g_params.ProtocolNamespace }];
      }
      delete msg._appProtocols;
    } else if (msg.name === 'SupportedAppProtocolRes' && msg.v2g_params?.SchemaID) {
      selectedSchemaId = String(msg.v2g_params.SchemaID);
      const matched = offeredApps.find((a) => String(a.SchemaID) === selectedSchemaId);
      if (matched?.ProtocolNamespace) negotiatedNs = matched.ProtocolNamespace;
    } else if (msg.name === 'SECCDiscoveryRes') {
      if (String(msg.v2g_params?.Security || '').includes('0x00')) sdpRequestsTls = true;
      const p = Number(msg.v2g_params?.SECC_Port || 0);
      if (p > 0) knownSeccPort = p;
    }
  }
  if (!negotiatedNs && offeredApps.length === 1) {
    negotiatedNs = offeredApps[0].ProtocolNamespace;
  }

  const tlsMessages = tlsResult?.tlsMessages || [];
  const messages = [...slacRes.messages, ...tlsMessages, ...v2gMessages];
  messages.sort((a, b) => (a.ts - b.ts) || (a.frame - b.frame));

  // Attach Wireshark-style Frame / L2 / L3 / L4 (/ TLS Record) stack layers to ALL raw capture messages
  if (Array.isArray(rawPackets) && rawPackets.length) {
    const pktByFrame = new Map(rawPackets.map((p) => [p.frameNo, p]));
    for (const m of messages) {
      const pkt = pktByFrame.get(m.frame);
      if (pkt) {
        const layerNodes = buildPacketLayerNodes(pkt, m._tlsLayer || null);
        if (layerNodes.length) {
          m.packet_layers = layerNodes;
        }
      }
      delete m._tlsLayer;
    }
  }

  const signals = {};
  const msgCounts = {};
  let prevTs = null;
  let seccPort = knownSeccPort;
  let evccPort = 0;

  for (const m of messages) {
    m.delta_ms = prevTs !== null ? Math.round((m.ts - prevTs) * 1000 * 1000) / 1000 : 0;
    prevTs = m.ts;
    msgCounts[m.name] = (msgCounts[m.name] || 0) + 1;

    if (m.stage !== 'SLAC' && m.sport && m.dport) {
      if (m.direction === 'EVSE -> EV' && !seccPort) {
        seccPort = m.sport;
        evccPort = m.dport;
      } else if (m.direction === 'EV -> EVSE' && !evccPort) {
        evccPort = m.sport;
        seccPort = m.dport;
      }
    }

    for (const [sigKey, val] of Object.entries(m.params || {})) {
      if (sigKey === 'SLAC_AvgAttenuation_dB') continue;
      (signals[sigKey] ||= []).push({ ts: m.ts, value: val, frame: m.frame, msg: m.name });
    }
  }

  if (slacRes.attenPoints.length) {
    signals.SLAC_AvgAttenuation_dB = slacRes.attenPoints.sort((a, b) => (a.ts - b.ts) || (a.frame - b.frame));
  }

  const stages = detectProtocolStages(messages);
  const faults = detectFaults(messages, signals, stages);
  const stats = calculateStats(signals);
  const energyKwh = calculateEnergyKwh(signals);
  const sessionEnd = messages.length ? messages[messages.length - 1].ts : 0;
  const meta = {};
  for (const k of Object.keys(signals)) {
    if (SIGNAL_METADATA[k]) meta[k] = SIGNAL_METADATA[k];
  }

  const hasV2gExiDecoded = v2gMessages.some((m) => m.decodedOk && !m.name.startsWith('SECCDiscovery'));
  const hasV2gDecoded = v2gMessages.some((m) => m.decodedOk);
  const hasV2gtpFailed = v2gMessages.some((m) => !m.decodedOk);
  const hasSlac = slacRes.messages.length > 0;
  const tlsDecrypted = Boolean(tlsResult?.decrypted);

  const method = tlsDecrypted && hasV2gExiDecoded
    ? (hasSlac ? 'browser_tls_exificient_slac' : 'browser_tls_exificient_exi')
    : hasV2gExiDecoded && hasSlac
      ? 'browser_exificient_slac'
      : hasV2gExiDecoded
        ? 'browser_exificient_exi'
        : hasSlac
          ? 'browser_slac'
          : hasV2gDecoded
            ? 'browser_sdp'
            : 'browser_v2gtp_fallback';

  const negotiatedSupported =
    !negotiatedNs ||
    (isIso2Ns(negotiatedNs) && !!grammars.iso2) ||
    (isDinNs(negotiatedNs) && !!grammars.din70121) ||
    (isIso20Ns(negotiatedNs) && (!!grammars.iso20Common || !!grammars.iso20Dc || !!grammars.iso20Ac));

  let warning = '';
  const tlsSummary = tlsResult?.summary || null;
  if (tlsDecrypted && hasV2gtpFailed && negotiatedNs && !negotiatedSupported) {
    warning = `${tlsSummary.version} (${tlsSummary.cipherName}) decrypted — ${tlsSummary.decryptedV2gtpCount} V2GTP frames extracted; negotiated ${negotiatedNs} (schema not loaded in static bundle).`;
  } else if (!tlsDecrypted && tlsSummary?.errors?.length) {
    warning = `TLS decryption issue: ${tlsSummary.errors[0]}`;
  } else if (!hasV2gExiDecoded && (hasTlsRecords || sdpRequestsTls) && !hasV2gtpFailed) {
    warning = 'TLS-encrypted V2G session detected (SLAC + SDP decoded; SAP/V2G are inside TLS and require TLS keys).';
  } else if (hasV2gtpFailed && negotiatedNs && !negotiatedSupported) {
    warning = `SLAC/SDP/SAP decoded — negotiated ${negotiatedNs} (schema not loaded in static bundle).`;
  } else if (hasV2gtpFailed) {
    warning = 'Some V2GTP EXI frames could not decode against DIN 70121 / ISO 15118-2 / SAP grammars — click a V2GTP_Frame row to inspect DecodeError.';
  }

  return {
    signals,
    messages,
    stages,
    stats,
    faults,
    energy_kwh: Number(energyKwh.toFixed(4)),
    session_end: Number(sessionEnd.toFixed(6)),
    msg_count: messages.length,
    msg_types: Object.fromEntries(Object.entries(msgCounts).sort((a, b) => b[1] - a[1])),
    secc_port: seccPort,
    evcc_port: evccPort,
    meta,
    method,
    ...(negotiatedNs ? { protocol_namespace: negotiatedNs } : {}),
    ...(tlsSummary?.detected ? { tls: tlsSummary } : {}),
    ...(warning ? { warning } : {}),
    filename,
  };
}

/**
 * Analyze a raw PCAP/PCAPNG ArrayBuffer synchronously (backward-compatible API).
 */
export function analyzePcapBuffer(arrayBuffer, filename, grammars = {}) {
  const parsed = parseCaptureFile(arrayBuffer);
  const { slacRawFrames, v2gtpFrames, hasTlsRecords } = extractProtocolFrames(parsed);
  return finalizeAnalysis({
    filename,
    grammars,
    slacRawFrames,
    v2gtpFrames,
    hasTlsRecords,
    rawPackets: parsed.packets,
  });
}

/**
 * Analyze a raw PCAP/PCAPNG ArrayBuffer with optional TLS 1.2 / 1.3 handshake inspection
 * and Web Crypto decryption using user-supplied SSLKEYLOGFILE text and/or embedded PCAPNG DSB blocks.
 */
export async function analyzePcapBufferAsync(arrayBuffer, filename, grammars = {}, options = {}) {
  const parsed = parseCaptureFile(arrayBuffer);
  const { slacRawFrames, v2gtpFrames, hasTlsRecords, tcpStreams } = extractProtocolFrames(parsed);

  // Merge embedded PCAPNG DSB secrets with any user-provided key log text
  const keyLogs = [];
  const keySources = [];
  if (Array.isArray(parsed.tlsKeyLogs) && parsed.tlsKeyLogs.length) {
    for (const raw of parsed.tlsKeyLogs) keyLogs.push(parseTlsKeyLog(raw));
    keySources.push('PCAPNG DSB');
  }
  if (options?.keyLogText) {
    const parsedUser = parseTlsKeyLog(options.keyLogText);
    if (hasAnyTlsKeys(parsedUser)) {
      keyLogs.push(parsedUser);
      keySources.push(options.keyLogName || 'SSLKEYLOGFILE');
    }
  }
  const mergedKeys = keyLogs.length ? mergeTlsKeyLogs(...keyLogs) : null;

  let tlsResult = null;
  if (hasTlsRecords && tcpStreams) {
    tlsResult = await processTlsStreams(tcpStreams, mergedKeys, {
      keySource: keySources.join(' + '),
    });
  }

  return finalizeAnalysis({
    filename,
    grammars,
    slacRawFrames,
    v2gtpFrames,
    hasTlsRecords,
    tlsResult,
    rawPackets: parsed.packets,
  });
}
