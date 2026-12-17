/**
 * Pure-browser HomePlug GreenPHY / ISO 15118-3 SLAC decoder (EtherType 0x88E1).
 * Builds parameter maps, hierarchical trees, exact MME-relative byte ranges,
 * and attenuation statistics without requiring tshark.
 */

export const SLAC_MMTYPE_MAP = {
  0x6064: ['CM_SLAC_PARM.REQ', 'EV -> EVSE'],
  0x6065: ['CM_SLAC_PARM.CNF', 'EVSE -> EV'],
  0x6068: ['CM_START_ATTEN_CHAR.REQ', 'EV -> EVSE'],
  0x6069: ['CM_START_ATTEN_CHAR.CNF', 'EVSE -> EV'],
  0x606A: ['CM_START_ATTEN_CHAR.IND', 'EV -> EVSE'],
  0x606B: ['CM_START_ATTEN_CHAR.RSP', 'EVSE -> EV'],
  0x606C: ['CM_ATTEN_CHAR.REQ', 'EVSE -> EV'],
  0x606D: ['CM_ATTEN_CHAR.CNF', 'EV -> EVSE'],
  0x606E: ['CM_ATTEN_CHAR.IND', 'EVSE -> EV'],
  0x606F: ['CM_ATTEN_CHAR.RSP', 'EV -> EVSE'],
  0x6074: ['CM_MNBC_SOUND.REQ', 'EV -> EVSE'],
  0x6075: ['CM_MNBC_SOUND.CNF', 'EVSE -> EV'],
  0x6076: ['CM_MNBC_SOUND.IND', 'EV -> EVSE'],
  0x6077: ['CM_MNBC_SOUND.RSP', 'EVSE -> EV'],
  0x6078: ['CM_VALIDATE.REQ', 'EV -> EVSE'],
  0x6079: ['CM_VALIDATE.CNF', 'EVSE -> EV'],
  0x607A: ['CM_VALIDATE.IND', 'EV -> EVSE'],
  0x607B: ['CM_VALIDATE.RSP', 'EVSE -> EV'],
  0x607C: ['CM_SLAC_MATCH.REQ', 'EV -> EVSE'],
  0x607D: ['CM_SLAC_MATCH.CNF', 'EVSE -> EV'],
  0x607E: ['CM_SLAC_MATCH.IND', 'EV -> EVSE'],
  0x607F: ['CM_SLAC_MATCH.RSP', 'EVSE -> EV'],
  0x6086: ['CM_ATTEN_PROFILE.IND', 'EVSE -> EV'],
  0x6008: ['CM_SET_KEY.REQ', 'EV -> EVSE'],
  0x6009: ['CM_SET_KEY.CNF', 'EVSE -> EV'],
  0x601C: ['CM_AMP_MAP.REQ', 'EV -> EVSE'],
  0x601D: ['CM_AMP_MAP.CNF', 'EVSE -> EV'],
  0x6060: ['CM_NW_STATS.REQ', 'EV -> EVSE'],
  0x6061: ['CM_NW_STATS.CNF', 'EVSE -> EV'],
};

export const SLAC_DESCRIPTIONS = {
  'CM_SLAC_PARM.REQ': 'EV initiates HomePlug GreenPHY SLAC parameter exchange with RunID and security preferences.',
  'CM_SLAC_PARM.CNF': 'EVSE responds with sounding target MAC, M-Sound count, timeout, and forwarding station.',
  'CM_START_ATTEN_CHAR.IND': 'EV announces start of MNBC attenuation characterization window.',
  'CM_MNBC_SOUND.IND': 'EV transmits broadband M-Sound pulse for EVSE line attenuation measurement.',
  'CM_ATTEN_PROFILE.IND': 'EVSE internal PLC modem reports per-group carrier attenuation profile (dB).',
  'CM_ATTEN_CHAR.IND': 'EVSE reports averaged SLAC attenuation profile across all carrier groups to EV.',
  'CM_ATTEN_CHAR.RSP': 'EV acknowledges receipt and acceptance of EVSE attenuation characterization.',
  'CM_VALIDATE.REQ': 'EV requests BCB toggle or pilot validation of matched EVSE.',
  'CM_VALIDATE.CNF': 'EVSE confirms BCB toggle count and validation result.',
  'CM_SLAC_MATCH.REQ': 'EV requests logical HomePlug GreenPHY AVLN pairing with selected EVSE.',
  'CM_SLAC_MATCH.CNF': 'EVSE returns Network Identifier (NID) and Network Membership Key (NMK) to pair PLC modems.',
  'CM_SET_KEY.REQ': 'Host configures HomePlug GreenPHY PLC modem NMK and NID.',
  'CM_SET_KEY.CNF': 'PLC modem confirms NMK/NID key configuration result.',
};

const EV_SRC_TYPES = new Set([0x6064, 0x6068, 0x606A, 0x6074, 0x6076, 0x6078, 0x607C, 0x606F]);
const EVSE_SRC_TYPES = new Set([0x6065, 0x606E, 0x6079, 0x607D]);

export function bytesToHex(bytes, sep = '') {
  const out = [];
  for (let i = 0; i < bytes.length; i += 1) {
    out.push(bytes[i].toString(16).padStart(2, '0'));
  }
  return out.join(sep);
}

export function formatHexDump(hexStr) {
  const clean = hexStr.replace(/\s+/g, '').toUpperCase();
  const rows = [];
  for (let i = 0; i < clean.length; i += 32) {
    const rowHex = clean.slice(i, i + 32);
    const spaced = rowHex.match(/.{1,2}/g)?.join(' ') || '';
    const off = (i / 2).toString(16).padStart(4, '0');
    rows.push(`${off}  ${spaced}`);
  }
  return rows.join('\n');
}

function macColon(bytes, off) {
  return bytesToHex(bytes.subarray(off, off + 6), ':');
}

function bytesColon(bytes, off, len) {
  return bytesToHex(bytes.subarray(off, off + len), ':');
}

function hexByte(val) {
  const s = `0x${val.toString(16).padStart(2, '0')}`;
  return val >= 10 ? `${s} (${val})` : s;
}

function uint16LE(bytes, off) {
  return bytes[off] | (bytes[off + 1] << 8);
}

/**
 * Decode all extracted raw SLAC frames in two passes (MAC role inference + field extraction).
 */
export function decodeSlacFrames(rawFrames) {
  if (!rawFrames.length) return { messages: [], attenPoints: [] };

  let evMac = '';
  let evseMac = '';
  const staged = [];

  for (const rf of rawFrames) {
    const mme = rf.payload;
    if (mme.length < 5) continue;
    const mmver = mme[0];
    const mmtype = uint16LE(mme, 1);
    const hdrLen = mmver >= 1 ? 5 : 3;

    if (EV_SRC_TYPES.has(mmtype) && rf.srcMac && rf.srcMac !== 'ff:ff:ff:ff:ff:ff') {
      evMac = evMac || rf.srcMac;
    }
    if (EVSE_SRC_TYPES.has(mmtype) && rf.srcMac && rf.srcMac !== 'ff:ff:ff:ff:ff:ff') {
      evseMac = evseMac || rf.srcMac;
    }

    // Explicit MAC fields inside CM_SLAC_MATCH / CM_ATTEN_PROFILE
    if (mmtype === 0x6086 && mme.length >= hdrLen + 6) {
      evMac = macColon(mme, hdrLen);
    } else if ((mmtype === 0x607C || mmtype === 0x607D) && mme.length >= hdrLen + 4 + 17 + 6 + 17 + 6) {
      evMac = macColon(mme, hdrLen + 4 + 17);
      evseMac = macColon(mme, hdrLen + 4 + 17 + 6 + 17);
    }

    staged.push({ ...rf, mme, mmver, mmtype, hdrLen });
  }

  const messages = [];
  const attenPoints = [];
  let prevTs = null;

  for (const item of staged) {
    const { mme, mmver, mmtype, hdrLen } = item;
    const metaEntry = SLAC_MMTYPE_MAP[mmtype];
    const msgName = metaEntry ? metaEntry[0] : `HOMEPLUG_0x${mmtype.toString(16).padStart(4, '0').toUpperCase()}`;

    let direction = metaEntry ? metaEntry[1] : 'EV <-> EVSE';
    if (evMac && item.srcMac === evMac) direction = 'EV -> EVSE';
    else if (evseMac && item.srcMac === evseMac) direction = 'EVSE -> EV';

    const hdrChildren = [
      { name: 'MMVersion', value: `0x${mmver.toString(16).padStart(2, '0')}`, byte_range: [0, 1] },
      { name: 'MMType', value: `0x${mmtype.toString(16).padStart(4, '0')}`, byte_range: [1, 3] },
    ];
    if (hdrLen === 5) {
      hdrChildren.push({ name: 'FMI', value: `0x${bytesToHex(mme.subarray(3, 5))}`, byte_range: [3, 5] });
    }
    const hdrNode = {
      name: 'HomePlug AV MME Header',
      byte_range: [0, hdrLen],
      children: hdrChildren,
    };

    const { children: bodyChildren, params: v2gParams, aagVals } = parseSlacPayloadFields(mmtype, mme, hdrLen);

    let msgParams = {};
    if (aagVals.length) {
      const avg = Math.round((aagVals.reduce((a, b) => a + b, 0) / aagVals.length) * 100) / 100;
      const min = Math.min(...aagVals);
      const max = Math.max(...aagVals);
      v2gParams.AAG_Avg_dB = avg;
      v2gParams.AAG_Min_dB = min;
      v2gParams.AAG_Max_dB = max;
      const preview = aagVals.slice(0, 6).join(', ') + (aagVals.length > 6 ? ', ...' : '');
      v2gParams.AAG_Profile_dB = `[${preview}] (avg ${avg} dB)`;
      msgParams.SLAC_AvgAttenuation_dB = avg;
      attenPoints.push({
        ts: Math.round(item.tsRel * 1e6) / 1e6,
        value: avg,
        frame: item.frameNo,
        msg: msgName,
      });
    }

    const fullHex = bytesToHex(mme).toUpperCase();
    const totalBytes = mme.length;
    const payloadBytes = Math.max(0, totalBytes - hdrLen);
    const deltaMs = prevTs !== null ? Math.round((item.tsRel - prevTs) * 1000 * 1000) / 1000 : 0;
    prevTs = item.tsRel;

    const msgBodyNode = {
      name: msgName,
      byte_range: totalBytes > hdrLen ? [hdrLen, totalBytes] : undefined,
      children: bodyChildren,
    };
    const slacRootNode = {
      name: 'SLAC_Message',
      byte_range: totalBytes > hdrLen ? [hdrLen, totalBytes] : undefined,
      children: [msgBodyNode],
    };

    messages.push({
      ts: Math.round(item.tsRel * 1e6) / 1e6,
      frame: item.frameNo,
      name: msgName,
      desc: SLAC_DESCRIPTIONS[msgName] || 'ISO 15118-3 HomePlug GreenPHY SLAC management frame.',
      direction,
      stage: 'SLAC',
      sport: 0,
      dport: 0,
      src_mac: item.srcMac,
      dst_mac: item.dstMac,
      payload_bytes: payloadBytes,
      delta_ms: deltaMs,
      session_id: v2gParams.RunID || '',
      schema: 'ISO 15118-3 / HomePlug GreenPHY',
      validation: '',
      full_hex: fullHex,
      header_len: hdrLen,
      payload_label: 'SLAC Payload',
      hex_dump: formatHexDump(fullHex),
      raw_xml: '',
      params: msgParams,
      v2g_params: v2gParams,
      v2g_tree: [hdrNode, slacRootNode],
    });
  }

  return { messages, attenPoints };
}

function parseSlacPayloadFields(mmtype, mme, p) {
  const children = [];
  const params = {};
  const aagVals = [];

  const pushScalar = (name, value, start, len, track = true) => {
    if (start + len > mme.length) return;
    children.push({ name, value, byte_range: [start, start + len] });
    if (track) params[name] = value;
  };
  const pushBytes = (name, start, len, track = true) => {
    if (start + len > mme.length) return;
    pushScalar(name, bytesColon(mme, start, len), start, len, track);
  };
  const pushAagList = (start, count) => {
    const avail = Math.min(count, Math.max(0, mme.length - start));
    if (!avail) return;
    const aagChildren = [];
    for (let i = 0; i < avail; i += 1) {
      const val = mme[start + i];
      aagVals.push(val);
      aagChildren.push({
        name: `AAG[${String(i).padStart(2, '0')}]`,
        value: `${val} dB`,
        byte_range: [start + i, start + i + 1],
      });
    }
    const avg = Math.round((aagVals.reduce((a, b) => a + b, 0) / aagVals.length) * 100) / 100;
    children.push({
      name: `AttenuationProfile (${avail} groups)`,
      value: `avg ${avg} dB`,
      byte_range: [start, start + avail],
      children: aagChildren,
    });
  };

  switch (mmtype) {
    case 0x6064: // CM_SLAC_PARM.REQ
      if (mme.length >= p + 10) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        pushBytes('RunID', p + 2, 8);
      }
      break;
    case 0x6065: // CM_SLAC_PARM.CNF
      if (mme.length >= p + 25) {
        pushBytes('MSoundTarget', p, 6);
        pushScalar('NumSounds', hexByte(mme[p + 6]), p + 6, 1);
        pushScalar('Timeout_100ms', String(mme[p + 7]), p + 7, 1);
        pushScalar('ResponseType', hexByte(mme[p + 8]), p + 8, 1);
        pushBytes('ForwardingSTA', p + 9, 6);
        pushScalar('ApplicationType', hexByte(mme[p + 15]), p + 15, 1);
        pushScalar('SecurityType', hexByte(mme[p + 16]), p + 16, 1);
        pushBytes('RunID', p + 17, 8);
      }
      break;
    case 0x6068:
    case 0x606A: // CM_START_ATTEN_CHAR.IND / .REQ
      if (mme.length >= p + 19) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        pushScalar('NumSounds', hexByte(mme[p + 2]), p + 2, 1);
        pushScalar('Timeout_100ms', String(mme[p + 3]), p + 3, 1);
        pushScalar('ResponseType', hexByte(mme[p + 4]), p + 4, 1);
        pushBytes('ForwardingSTA', p + 5, 6);
        pushBytes('RunID', p + 11, 8);
      }
      break;
    case 0x6074:
    case 0x6076: // CM_MNBC_SOUND.IND / .REQ
      if (mme.length >= p + 52) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        pushBytes('SenderID', p + 2, 17);
        pushScalar('RemainingSounds', String(mme[p + 19]), p + 19, 1);
        pushBytes('RunID', p + 20, 8);
        pushBytes('RandomValue', p + 36, 16);
      }
      break;
    case 0x6086: // CM_ATTEN_PROFILE.IND
      if (mme.length >= p + 8) {
        pushBytes('PEVMAC', p, 6);
        const groups = mme[p + 6];
        pushScalar('NumGroups', hexByte(groups), p + 6, 1);
        pushAagList(p + 8, groups);
      }
      break;
    case 0x606E: // CM_ATTEN_CHAR.IND
      if (mme.length >= p + 52) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        pushBytes('SourceMAC', p + 2, 6);
        pushBytes('RunID', p + 8, 8);
        pushBytes('SourceID', p + 16, 17);
        pushBytes('ResponseID', p + 33, 17);
        pushScalar('NumSounds', String(mme[p + 50]), p + 50, 1);
        const groups = mme[p + 51];
        pushScalar('NumGroups', String(groups), p + 51, 1);
        pushAagList(p + 52, groups);
      }
      break;
    case 0x606F: // CM_ATTEN_CHAR.RSP
      if (mme.length >= p + 34) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        pushBytes('SourceMAC', p + 2, 6);
        pushBytes('RunID', p + 8, 8);
        pushBytes('SourceID', p + 16, 17);
        pushScalar('Result', hexByte(mme[p + 33]), p + 33, 1);
      }
      break;
    case 0x6078: // CM_VALIDATE.REQ
      if (mme.length >= p + 3) {
        pushScalar('SignalType', hexByte(mme[p]), p, 1);
        pushScalar('Timer', String(mme[p + 1]), p + 1, 1);
        pushScalar('Result', hexByte(mme[p + 2]), p + 2, 1);
      }
      break;
    case 0x6079: // CM_VALIDATE.CNF
      if (mme.length >= p + 3) {
        pushScalar('SignalType', hexByte(mme[p]), p, 1);
        pushScalar('ToggleNum', String(mme[p + 1]), p + 1, 1);
        pushScalar('Result', hexByte(mme[p + 2]), p + 2, 1);
      }
      break;
    case 0x607C: // CM_SLAC_MATCH.REQ
      if (mme.length >= p + 58) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        const mvfLen = uint16LE(mme, p + 2);
        pushScalar('MatchFieldLength', `0x${mvfLen.toString(16).padStart(4, '0')} (${mvfLen})`, p + 2, 2);
        pushBytes('PEVID', p + 4, 17);
        pushBytes('PEVMAC', p + 21, 6);
        pushBytes('EVSEID', p + 27, 17);
        pushBytes('EVSEMAC', p + 44, 6);
        pushBytes('RunID', p + 50, 8);
      }
      break;
    case 0x607D: // CM_SLAC_MATCH.CNF
      if (mme.length >= p + 90) {
        pushScalar('ApplicationType', hexByte(mme[p]), p, 1);
        pushScalar('SecurityType', hexByte(mme[p + 1]), p + 1, 1);
        const mvfLen = uint16LE(mme, p + 2);
        pushScalar('MatchFieldLength', `0x${mvfLen.toString(16).padStart(4, '0')} (${mvfLen})`, p + 2, 2);
        pushBytes('PEVID', p + 4, 17);
        pushBytes('PEVMAC', p + 21, 6);
        pushBytes('EVSEID', p + 27, 17);
        pushBytes('EVSEMAC', p + 44, 6);
        pushBytes('RunID', p + 50, 8);
        pushBytes('NID', p + 66, 7);
        pushBytes('NMK', p + 74, 16);
      }
      break;
    case 0x6008: // CM_SET_KEY.REQ
      if (mme.length >= p + 32) {
        pushScalar('KeyType', hexByte(mme[p]), p, 1);
        pushBytes('MyNonce', p + 1, 4);
        pushBytes('YourNonce', p + 5, 4);
        pushScalar('PID', hexByte(mme[p + 9]), p + 9, 1);
        pushScalar('PRN', `0x${uint16LE(mme, p + 10).toString(16).padStart(4, '0')}`, p + 10, 2);
        pushScalar('PMN', hexByte(mme[p + 12]), p + 12, 1);
        pushScalar('CCoCapability', hexByte(mme[p + 13]), p + 13, 1);
        pushBytes('NID', p + 14, 7);
        pushScalar('NewEKS', hexByte(mme[p + 21]), p + 21, 1);
        pushBytes('NMK', p + 22, 16);
      }
      break;
    case 0x6009: // CM_SET_KEY.CNF
      if (mme.length >= p + 11) {
        pushScalar('Result', hexByte(mme[p]), p, 1);
        pushBytes('MyNonce', p + 1, 4);
        pushBytes('YourNonce', p + 5, 4);
        pushScalar('PID', hexByte(mme[p + 9]), p + 9, 1);
      }
      break;
    default:
      if (mme.length > p) {
        pushBytes('RawPayload', p, mme.length - p, false);
      }
      break;
  }

  return { children, params, aagVals };
}
