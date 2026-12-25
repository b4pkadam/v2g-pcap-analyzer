/**
 * Browser V2GTP + EXIficient.js decoder for SAP, ISO 15118-2, and DIN SPEC 70121 EXI payloads.
 * Produces structured XML, V2G parameter maps, hierarchical trees with EXI byte offsets,
 * and message-scoped physical signals.
 */

import { Grammars, EXIDecoder } from './vendor/exificient-esm.js';
import { bytesToHex, formatHexDump } from './slacDecoder.js';

export const V2G_ALLOWED_SIGNALS = {
  SupportedAppProtocolReq: new Set(),
  SupportedAppProtocolRes: new Set(),
  SECCDiscoveryReq: new Set(),
  SECCDiscoveryRes: new Set(),
  SessionSetupReq: new Set(),
  SessionSetupRes: new Set(),
  ServiceDiscoveryReq: new Set(),
  ServiceDiscoveryRes: new Set(),
  ServiceDetailReq: new Set(),
  ServiceDetailRes: new Set(),
  ServicePaymentSelectionReq: new Set(),
  ServicePaymentSelectionRes: new Set(),
  PaymentServiceSelectionReq: new Set(),
  PaymentServiceSelectionRes: new Set(),
  PaymentDetailsReq: new Set(),
  PaymentDetailsRes: new Set(),
  ContractAuthenticationReq: new Set(),
  ContractAuthenticationRes: new Set(),
  AuthorizationReq: new Set(),
  AuthorizationRes: new Set(),
  ChargeParameterDiscoveryReq: new Set(['EV_MaxVoltage_V', 'EV_MaxCurrent_A', 'EV_MaxPower_kW', 'EV_PresentSOC_percent', 'EV_RESS_SOC_percent']),
  ChargeParameterDiscoveryRes: new Set(['EVSE_MaxVoltage_V', 'EVSE_MaxCurrent_A', 'EVSE_MaxPower_kW']),
  CableCheckReq: new Set(['EV_PresentSOC_percent', 'EV_RESS_SOC_percent']),
  CableCheckRes: new Set(['EVSE_PresentVoltage_V', 'EVSE_PresentCurrent_A']),
  PreChargeReq: new Set(['EV_TargetVoltage_V', 'EV_TargetCurrent_A', 'EV_PresentSOC_percent', 'EV_RESS_SOC_percent']),
  PreChargeRes: new Set(['EVSE_PresentVoltage_V', 'EVSE_PresentCurrent_A']),
  PowerDeliveryReq: new Set(['EV_PresentSOC_percent', 'EV_RESS_SOC_percent']),
  PowerDeliveryRes: new Set(),
  CurrentDemandReq: new Set(['EV_TargetVoltage_V', 'EV_TargetCurrent_A', 'EV_MaxVoltage_V', 'EV_MaxCurrent_A', 'EV_MaxPower_kW', 'EV_PresentSOC_percent', 'EV_RESS_SOC_percent', 'CalcPowerTarget_kW']),
  CurrentDemandRes: new Set(['EVSE_PresentVoltage_V', 'EVSE_PresentCurrent_A', 'EVSE_MaxVoltage_V', 'EVSE_MaxCurrent_A', 'EVSE_MaxPower_kW', 'CalcPowerPresent_kW']),
  ChargingStatusReq: new Set(),
  ChargingStatusRes: new Set(['EVSE_MaxCurrent_A']),
  MeteringReceiptReq: new Set(),
  MeteringReceiptRes: new Set(),
  MeteringConfirmationReq: new Set(),
  MeteringConfirmationRes: new Set(),
  WeldingDetectionReq: new Set(['EV_PresentSOC_percent', 'EV_RESS_SOC_percent']),
  WeldingDetectionRes: new Set(['EVSE_PresentVoltage_V']),
  SessionStopReq: new Set(),
  SessionStopRes: new Set(),
  // ISO 15118-20 Common & DC/AC message scopes
  AuthorizationSetupReq: new Set(),
  AuthorizationSetupRes: new Set(),
  ScheduleExchangeReq: new Set(),
  ScheduleExchangeRes: new Set(),
  VehicleCheckInReq: new Set(),
  VehicleCheckInRes: new Set(),
  VehicleCheckOutReq: new Set(),
  VehicleCheckOutRes: new Set(),
  CertificateInstallationReq: new Set(),
  CertificateInstallationRes: new Set(),
  DC_ChargeParameterDiscoveryReq: new Set(['EV_MaxVoltage_V', 'EV_MaxCurrent_A', 'EV_MaxPower_kW', 'EV_PresentSOC_percent']),
  DC_ChargeParameterDiscoveryRes: new Set(['EVSE_MaxVoltage_V', 'EVSE_MaxCurrent_A', 'EVSE_MaxPower_kW']),
  DC_CableCheckReq: new Set(),
  DC_CableCheckRes: new Set(),
  DC_PreChargeReq: new Set(['EV_TargetVoltage_V', 'EV_TargetCurrent_A', 'EV_PresentSOC_percent']),
  DC_PreChargeRes: new Set(['EVSE_PresentVoltage_V']),
  DC_ChargeLoopReq: new Set(['EV_TargetVoltage_V', 'EV_TargetCurrent_A', 'EV_MaxVoltage_V', 'EV_MaxCurrent_A', 'EV_MaxPower_kW', 'EV_PresentSOC_percent', 'CalcPowerTarget_kW']),
  DC_ChargeLoopRes: new Set(['EVSE_PresentVoltage_V', 'EVSE_PresentCurrent_A', 'EVSE_MaxVoltage_V', 'EVSE_MaxCurrent_A', 'EVSE_MaxPower_kW', 'CalcPowerPresent_kW']),
  DC_WeldingDetectionReq: new Set(),
  DC_WeldingDetectionRes: new Set(['EVSE_PresentVoltage_V']),
  AC_ChargeParameterDiscoveryReq: new Set(['EV_MaxVoltage_V', 'EV_MaxCurrent_A', 'EV_MaxPower_kW']),
  AC_ChargeParameterDiscoveryRes: new Set(['EVSE_MaxVoltage_V', 'EVSE_MaxCurrent_A', 'EVSE_MaxPower_kW']),
  AC_ChargeLoopReq: new Set(['EV_MaxPower_kW', 'EV_PresentSOC_percent']),
  AC_ChargeLoopRes: new Set(['EVSE_MaxPower_kW']),
};

export const V2G_MSG_DESCRIPTIONS = {
  SECCDiscoveryReq: 'EV broadcasts UDP SECC Discovery Request with requested security (TLS/No-TLS) and transport.',
  SECCDiscoveryRes: 'EVSE responds with SECC IPv6 address, TCP/TLS port, and security/transport mode.',
  SupportedAppProtocolReq: 'EV initiates protocol handshake specifying supported ISO 15118 / DIN 70121 versions.',
  SupportedAppProtocolRes: 'EVSE acknowledges and selects agreed application protocol schema.',
  SessionSetupReq: 'EV requests session creation with EVCCID identifier.',
  SessionSetupRes: 'EVSE creates session and assigns unique SessionID.',
  ServiceDiscoveryReq: 'EV queries available charging services and payment options.',
  ServiceDiscoveryRes: 'EVSE provides list of supported energy transfer services and pricing models.',
  ServicePaymentSelectionReq: 'EV selects payment option and requested charging service ID (DIN 70121).',
  ServicePaymentSelectionRes: 'EVSE confirms payment option and service selection (DIN 70121).',
  PaymentServiceSelectionReq: 'EV selects payment method (Contract or External Identification).',
  PaymentServiceSelectionRes: 'EVSE confirms payment selection.',
  ContractAuthenticationReq: 'EV initiates contract/EIM authentication check with EVSE (DIN 70121).',
  ContractAuthenticationRes: 'EVSE reports authentication result and EVSEProcessing status (DIN 70121).',
  AuthorizationReq: 'EV presents RFID/EIM or Plug&Charge digital certificate for validation.',
  AuthorizationRes: 'EVSE confirms authorization and EVSEProcessing status.',
  ChargeParameterDiscoveryReq: 'EV communicates battery limits, capacity, and target energy request.',
  ChargeParameterDiscoveryRes: 'EVSE provides power limits, voltage/current boundaries, and tariff schedule.',
  CableCheckReq: 'EV requests EVSE to initiate high-voltage cable insulation test.',
  CableCheckRes: 'EVSE performs insulation monitoring and reports status.',
  PreChargeReq: 'EV requests output voltage ramp to match battery pack terminal voltage.',
  PreChargeRes: 'EVSE adjusts present output voltage within 20V of EV battery voltage.',
  PowerDeliveryReq: 'EV authorizes closing contactors and energizing the charging circuit.',
  PowerDeliveryRes: 'EVSE confirms contactors closed and ready for current transfer.',
  CurrentDemandReq: 'Cyclic real-time charging loop: EV requests instant target voltage and current.',
  CurrentDemandRes: 'Cyclic real-time charging loop: EVSE reports actual present voltage and current.',
  WeldingDetectionReq: 'EV requests contactor welding check following current ramp-down.',
  WeldingDetectionRes: 'EVSE reports welding detection isolation result.',
  SessionStopReq: 'EV terminates session and requests connector unlocking.',
  SessionStopRes: 'EVSE safely terminates communication and unlocks charge inlet.',
  AuthorizationSetupReq: 'EV queries supported authorization services (EIM / PnC) in ISO 15118-20.',
  AuthorizationSetupRes: 'EVSE reports available authorization modes and certificate installation support.',
  ScheduleExchangeReq: 'EV sends energy request and requests Scheduled or Dynamic control mode (ISO 15118-20).',
  ScheduleExchangeRes: 'EVSE returns schedule tuples or confirms Dynamic control mode.',
  DC_ChargeParameterDiscoveryReq: 'EV sends DC voltage/current/power limits (ISO 15118-20).',
  DC_ChargeParameterDiscoveryRes: 'EVSE sends DC voltage/current/power limits (ISO 15118-20).',
  DC_CableCheckReq: 'EV requests EVSE DC cable insulation check (ISO 15118-20).',
  DC_CableCheckRes: 'EVSE reports cable insulation check progress (ISO 15118-20).',
  DC_PreChargeReq: 'EV sends present/target voltage for DC pre-charge matching (ISO 15118-20).',
  DC_PreChargeRes: 'EVSE reports actual present output voltage during pre-charge (ISO 15118-20).',
  DC_ChargeLoopReq: 'Cyclic ISO 15118-20 DC charging loop with SOC, display parameters, and energy/power requests.',
  DC_ChargeLoopRes: 'Cyclic ISO 15118-20 DC charging loop reporting present voltage/current and dynamic limits.',
  DC_WeldingDetectionReq: 'EV requests contactor welding detection after power stop (ISO 15118-20).',
  DC_WeldingDetectionRes: 'EVSE reports residual output voltage during welding detection (ISO 15118-20).',
  AC_ChargeParameterDiscoveryReq: 'EV sends AC charging power limits (ISO 15118-20).',
  AC_ChargeParameterDiscoveryRes: 'EVSE sends AC charging power limits (ISO 15118-20).',
  AC_ChargeLoopReq: 'Cyclic ISO 15118-20 AC charging loop request.',
  AC_ChargeLoopRes: 'Cyclic ISO 15118-20 AC charging loop response.',
};

const PHYSICAL_TO_SIGNAL = {
  EVSEPresentVoltage: 'EVSE_PresentVoltage_V',
  EVSEPresentCurrent: 'EVSE_PresentCurrent_A',
  EVTargetVoltage: 'EV_TargetVoltage_V',
  EVTargetCurrent: 'EV_TargetCurrent_A',
  EVSEMaximumVoltageLimit: 'EVSE_MaxVoltage_V',
  EVSEMaximumCurrentLimit: 'EVSE_MaxCurrent_A',
  EVMaximumVoltageLimit: 'EV_MaxVoltage_V',
  EVMaximumCurrentLimit: 'EV_MaxCurrent_A',
  EVSEMaximumPowerLimit: 'EVSE_MaxPower_kW',
  EVMaximumPowerLimit: 'EV_MaxPower_kW',
  // ISO 15118-20 element names (RationalNumberType)
  EVSEMaximumVoltage: 'EVSE_MaxVoltage_V',
  EVSEMaximumCurrent: 'EVSE_MaxCurrent_A',
  EVSEMaximumChargeCurrent: 'EVSE_MaxCurrent_A',
  EVSEMaximumChargePower: 'EVSE_MaxPower_kW',
  EVMaximumVoltage: 'EV_MaxVoltage_V',
  EVMaximumCurrent: 'EV_MaxCurrent_A',
  EVMaximumChargeCurrent: 'EV_MaxCurrent_A',
  EVMaximumChargePower: 'EV_MaxPower_kW',
};

const IMPLIED_UNITS_ISO20 = {
  EVSEPresentVoltage: 'V',
  EVPresentVoltage: 'V',
  EVTargetVoltage: 'V',
  EVSEMaximumVoltage: 'V',
  EVSEMinimumVoltage: 'V',
  EVMaximumVoltage: 'V',
  EVMinimumVoltage: 'V',
  EVSEPresentCurrent: 'A',
  EVTargetCurrent: 'A',
  EVSEMaximumChargeCurrent: 'A',
  EVSEMinimumChargeCurrent: 'A',
  EVMaximumChargeCurrent: 'A',
  EVMinimumChargeCurrent: 'A',
  EVSEMaximumChargePower: 'W',
  EVSEMinimumChargePower: 'W',
  EVMaximumChargePower: 'W',
  EVMinimumChargePower: 'W',
  BatteryEnergyCapacity: 'Wh',
  EVTargetEnergyRequest: 'Wh',
  EVMaximumEnergyRequest: 'Wh',
  EVMinimumEnergyRequest: 'Wh',
};

const SCALAR_TO_SIGNAL = {
  PresentSOC: 'EV_PresentSOC_percent',
  EVRESSSOC: 'EV_RESS_SOC_percent',
};

export const SIGNAL_BOUNDS = {
  EVSE_PresentVoltage_V: [-10, 1500],
  EVSE_PresentCurrent_A: [-10, 1500],
  EV_TargetVoltage_V: [-10, 1500],
  EV_TargetCurrent_A: [-10, 1500],
  EVSE_MaxVoltage_V: [0, 1500],
  EVSE_MaxCurrent_A: [0, 1500],
  EV_MaxVoltage_V: [0, 1500],
  EV_MaxCurrent_A: [0, 1500],
  EV_PresentSOC_percent: [0, 100],
  EV_RESS_SOC_percent: [0, 100],
  CalcPowerPresent_kW: [-5, 1000],
  CalcPowerTarget_kW: [-5, 1000],
  EVSE_MaxPower_kW: [0, 1000],
  EV_MaxPower_kW: [0, 1000],
};

function withinSignalBounds(sigKey, val) {
  const b = SIGNAL_BOUNDS[sigKey];
  if (!b) return true;
  return val >= b[0] && val <= b[1];
}

class TreeTraceHandler {
  constructor(hdrOffset = 8) {
    this.hdrOffset = hdrOffset;
    this.root = null;
    this.stack = [];
    this.xmlParts = [];
  }
  startDocument() {}
  endDocument() {}
  onStartElementOffset(uri, localName, startByte) {
    const node = {
      name: localName,
      _startByte: this.hdrOffset + startByte,
      _attrs: [],
      _text: '',
      children: [],
    };
    if (this.stack.length) {
      this.stack[this.stack.length - 1].children.push(node);
    } else {
      this.root = node;
    }
    this.stack.push(node);
  }
  startElement(uri, localName) {
    this.xmlParts.push(`<${localName}>`);
  }
  attribute(uri, localName, value) {
    const valStr = String(value);
    if (this.stack.length) {
      this.stack[this.stack.length - 1]._attrs.push({ name: localName, value: valStr });
    }
    // Inject attribute into the most recent opening tag in xmlParts for accurate Hex/XML view
    if (this.xmlParts.length) {
      const last = this.xmlParts[this.xmlParts.length - 1];
      if (last.startsWith('<') && !last.startsWith('</') && last.endsWith('>')) {
        this.xmlParts[this.xmlParts.length - 1] = `${last.slice(0, -1)} ${localName}="${valStr}">`;
      }
    }
  }
  characters(chars) {
    if (this.stack.length) {
      this.stack[this.stack.length - 1]._text += String(chars);
    }
    this.xmlParts.push(String(chars));
  }
  onEndElementOffset(uri, localName, endByte) {
    const node = this.stack[this.stack.length - 1];
    if (node) {
      node._endByte = Math.max(node._startByte + 1, this.hdrOffset + endByte);
    }
  }
  endElement(uri, localName) {
    this.stack.pop();
    this.xmlParts.push(`</${localName}>`);
  }
}

function finalizeTreeNode(node, flatParams, numericSignals, warnings = null) {
  const byteRange =
    typeof node._startByte === 'number' && typeof node._endByte === 'number'
      ? [node._startByte, node._endByte]
      : undefined;

  const attrNodes = Array.isArray(node._attrs) && node._attrs.length
    ? node._attrs.map((a) => ({ name: `@${a.name}`, value: a.value }))
    : [];

  if (!node.children.length) {
    const val = (node._text || '').trim();
    if (val) flatParams[node.name] = val;
    if (node.name in SCALAR_TO_SIGNAL && val !== '' && !Number.isNaN(Number(val))) {
      const sKey = SCALAR_TO_SIGNAL[node.name];
      const numVal = Number(val);
      if (withinSignalBounds(sKey, numVal)) numericSignals[sKey] = numVal;
    }
    const out = { name: node.name };
    if (val) out.value = val;
    if (attrNodes.length) out.children = attrNodes;
    if (byteRange) out.byte_range = byteRange;
    return out;
  }

  // Collapse ISO 15118 PhysicalValueType (Value * 10^Multiplier + Unit) or ISO 15118-20 RationalNumberType (Value * 10^Exponent)
  // while preserving Exponent/Multiplier, Value, and Unit child nodes verbatim for Wireshark-grade inspection.
  const childNames = new Set(node.children.map((c) => c.name));
  if (childNames.has('Value') && (childNames.has('Multiplier') || childNames.has('Exponent'))) {
    const byName = Object.fromEntries(node.children.map((c) => [c.name, (c._text || '').trim()]));
    const rawVal = Number(byName.Value || 0);
    const exp = Number(byName.Multiplier ?? byName.Exponent ?? 0);
    const unit = byName.Unit || IMPLIED_UNITS_ISO20[node.name] || '';
    const scaled = rawVal * Math.pow(10, exp);
    const cleanScaled = Math.abs(scaled - Math.round(scaled)) < 1e-9 ? Math.round(scaled) : Number(scaled.toFixed(4));
    const display = unit ? `${cleanScaled} ${unit}` : String(cleanScaled);
    if (warnings && (rawVal < -32768 || rawVal > 32767)) {
      warnings.push(`${node.name}.Value=${rawVal} exceeds xs:short range (-32768..32767); exponent=${exp}`);
    }
    flatParams[node.name] = display;
    if (node.name in PHYSICAL_TO_SIGNAL) {
      const sigKey = PHYSICAL_TO_SIGNAL[node.name];
      const scaledUnit = sigKey.endsWith('_kW') && (unit === 'W' || !unit) ? cleanScaled / 1000 : cleanScaled;
      if (withinSignalBounds(sigKey, scaledUnit)) numericSignals[sigKey] = scaledUnit;
    }
    const rawChildren = [
      ...attrNodes,
      ...node.children.map((c) => finalizeTreeNode(c, {}, {}, null)),
    ];
    const out = { name: node.name, value: display, children: rawChildren };
    if (byteRange) out.byte_range = byteRange;
    return out;
  }

  const out = {
    name: node.name,
    children: [
      ...attrNodes,
      ...node.children.map((c) => finalizeTreeNode(c, flatParams, numericSignals, warnings)),
    ],
  };
  if (byteRange) out.byte_range = byteRange;
  return out;
}

function buildV2gtpHeaderNode(fullBytes) {
  const ver = `0x${fullBytes[0].toString(16).padStart(2, '0')}`;
  const inv = `0x${fullBytes[1].toString(16).padStart(2, '0')}`;
  const ptype = `0x${((fullBytes[2] << 8) | fullBytes[3]).toString(16).padStart(4, '0')}`;
  const plen = ((fullBytes[4] << 24) >>> 0) + (fullBytes[5] << 16) + (fullBytes[6] << 8) + fullBytes[7];
  return {
    name: 'V2G Transfer Protocol',
    byte_range: [0, 8],
    children: [
      { name: 'ProtocolVersion', value: ver, byte_range: [0, 1] },
      { name: 'InverseProtocolVersion', value: inv, byte_range: [1, 2] },
      { name: 'PayloadType', value: ptype, byte_range: [2, 4] },
      { name: 'PayloadLength', value: `${plen} bytes`, byte_range: [4, 8] },
    ],
  };
}

function extractMessageName(root) {
  if (!root) return 'V2GTP_Frame';
  if (root.name === 'supportedAppProtocolReq') return 'SupportedAppProtocolReq';
  if (root.name === 'supportedAppProtocolRes') return 'SupportedAppProtocolRes';
  if (root.name === 'V2G_Message') {
    const body = root.children?.find((c) => c.name === 'Body');
    if (body?.children?.length) return body.children[0].name;
  }
  return root.name;
}

function formatIpv6(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  }
  // RFC 5952 canonical zero-run compression (e.g., 0:0:0:0:0:0:0:1 -> ::1)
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
  const head = groups.slice(0, bestStart).join(':');
  const tail = groups.slice(bestStart + bestLen).join(':');
  return `${head}::${tail}`;
}

function decodeSdpPdu(pdu, fullHex, hdrNode) {
  const { frameNo, tsRel, sport, dport, payloadLen, payloadType, exiBytes } = pdu;
  const secLabel = (b) => (b === 0x00 ? '0x00 (TLS)' : b === 0x10 ? '0x10 (No TLS)' : `0x${b.toString(16).padStart(2, '0')}`);
  const trpLabel = (b) => (b === 0x00 ? '0x00 (TCP)' : b === 0x10 ? '0x10 (UDP)' : `0x${b.toString(16).padStart(2, '0')}`);

  if (payloadType === 0x9000 && exiBytes.length >= 2) {
    const sec = secLabel(exiBytes[0]);
    const trp = trpLabel(exiBytes[1]);
    return {
      decodedOk: true,
      frame: frameNo,
      ts: Math.round(tsRel * 1e6) / 1e6,
      name: 'SECCDiscoveryReq',
      desc: V2G_MSG_DESCRIPTIONS.SECCDiscoveryReq,
      direction: 'EV -> EVSE',
      stage: 'SessionSetup',
      sport,
      dport,
      payload_bytes: payloadLen,
      session_id: '',
      schema: 'ISO 15118-2 / V2GTP SDP',
      validation: 'UDP V2GTP SDP',
      full_hex: fullHex,
      header_len: 8,
      payload_label: 'SDP Payload',
      hex_dump: formatHexDump(fullHex),
      raw_xml: '',
      params: {},
      v2g_params: { Security: sec, TransportProtocol: trp },
      v2g_tree: [
        hdrNode,
        {
          name: 'SDP_Message',
          byte_range: [8, 10],
          children: [
            {
              name: 'SECCDiscoveryReq',
              byte_range: [8, 10],
              children: [
                { name: 'Security', value: sec, byte_range: [8, 9] },
                { name: 'TransportProtocol', value: trp, byte_range: [9, 10] },
              ],
            },
          ],
        },
      ],
    };
  }

  if (payloadType === 0x9001 && exiBytes.length >= 20) {
    const ip = formatIpv6(exiBytes.subarray(0, 16));
    const port = (exiBytes[16] << 8) | exiBytes[17];
    const sec = secLabel(exiBytes[18]);
    const trp = trpLabel(exiBytes[19]);
    return {
      decodedOk: true,
      frame: frameNo,
      ts: Math.round(tsRel * 1e6) / 1e6,
      name: 'SECCDiscoveryRes',
      desc: V2G_MSG_DESCRIPTIONS.SECCDiscoveryRes,
      direction: 'EVSE -> EV',
      stage: 'SessionSetup',
      sport,
      dport,
      payload_bytes: payloadLen,
      session_id: '',
      schema: 'ISO 15118-2 / V2GTP SDP',
      validation: 'UDP V2GTP SDP',
      full_hex: fullHex,
      header_len: 8,
      payload_label: 'SDP Payload',
      hex_dump: formatHexDump(fullHex),
      raw_xml: '',
      params: {},
      v2g_params: { SECC_IPAddress: ip, SECC_Port: String(port), Security: sec, TransportProtocol: trp },
      v2g_tree: [
        hdrNode,
        {
          name: 'SDP_Message',
          byte_range: [8, 28],
          children: [
            {
              name: 'SECCDiscoveryRes',
              byte_range: [8, 28],
              children: [
                { name: 'SECC_IPAddress', value: ip, byte_range: [8, 24] },
                { name: 'SECC_Port', value: String(port), byte_range: [24, 26] },
                { name: 'Security', value: sec, byte_range: [26, 27] },
                { name: 'TransportProtocol', value: trp, byte_range: [27, 28] },
              ],
            },
          ],
        },
      ],
    };
  }
  return null;
}

export class BrowserV2gDecoder {
  constructor(
    sapGrammarJson,
    iso2GrammarJson,
    dinGrammarJson = null,
    iso20CommonGrammarJson = null,
    iso20DcGrammarJson = null,
    iso20AcGrammarJson = null,
  ) {
    this.sapGrammars = sapGrammarJson ? Grammars.fromJson(sapGrammarJson) : null;
    this.iso2Grammars = iso2GrammarJson ? Grammars.fromJson(iso2GrammarJson) : null;
    this.dinGrammars = dinGrammarJson ? Grammars.fromJson(dinGrammarJson) : null;
    this.iso20CommonGrammars = iso20CommonGrammarJson ? Grammars.fromJson(iso20CommonGrammarJson) : null;
    this.iso20DcGrammars = iso20DcGrammarJson ? Grammars.fromJson(iso20DcGrammarJson) : null;
    this.iso20AcGrammars = iso20AcGrammarJson ? Grammars.fromJson(iso20AcGrammarJson) : null;
  }

  _tryDecode(grammars, exiBytes, schemaLabel, strict = false) {
    if (!grammars) return null;
    const decoder = new EXIDecoder(grammars, { strict });
    const handler = new TreeTraceHandler(8);
    decoder.registerEventHandler(handler);
    decoder.decode(exiBytes);
    if (!handler.root) return null;
    return { handler, schemaLabel, strict };
  }

  decodeV2gtpPdu(pdu, opts = {}) {
    const { frameNo, tsRel, sport, dport, payloadLen, fullBytes, exiBytes } = pdu;
    const fullHex = bytesToHex(fullBytes).toUpperCase();
    const hdrNode = buildV2gtpHeaderNode(fullBytes);

    if (pdu.payloadType === 0x9000 || pdu.payloadType === 0x9001) {
      const sdp = decodeSdpPdu(pdu, fullHex, hdrNode);
      if (sdp) return sdp;
    }

    let decoded = null;
    const decodeErrors = [];
    const skipReason = opts.skipReason || opts.skipIso2Reason;
    if (skipReason) {
      decodeErrors.push(skipReason);
    } else if (exiBytes.length > 0 && (pdu.payloadType === 0x8001 || pdu.payloadType === 0x8002 || pdu.payloadType === 0x8003 || pdu.payloadType === 0x8004)) {
      // Strip optional 4-byte "$EXI" cookie header (0x24 0x45 0x58 0x49) if present
      const exiStream =
        exiBytes.length > 4 &&
        exiBytes[0] === 0x24 &&
        exiBytes[1] === 0x45 &&
        exiBytes[2] === 0x58 &&
        exiBytes[3] === 0x49
          ? exiBytes.subarray(4)
          : exiBytes;

      // Heuristic: SAP payloads start cleanly with SAP grammar (short frames or byte[1] in {0x00, 0x07, 0x40})
      const sapHint =
        exiStream.length < 48 ||
        exiStream[1] === 0x00 ||
        exiStream[1] === 0x07 ||
        exiStream[1] === 0x40;

      let schemaOrder;
      if (pdu.payloadType === 0x8002) {
        schemaOrder = [[this.iso20CommonGrammars, 'urn:iso:std:iso:15118:-20:CommonMessages']];
      } else if (pdu.payloadType === 0x8003) {
        schemaOrder = [[this.iso20AcGrammars, 'urn:iso:std:iso:15118:-20:AC']];
      } else if (pdu.payloadType === 0x8004 && (opts.schemaHint === 'iso20' || this.iso20DcGrammars)) {
        schemaOrder = [[this.iso20DcGrammars, 'urn:iso:std:iso:15118:-20:DC']];
      } else if (opts.schemaHint === 'din70121') {
        schemaOrder = sapHint
          ? [
              [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
              [this.dinGrammars, 'urn:din:70121:2012:MsgDef'],
            ]
          : [
              [this.dinGrammars, 'urn:din:70121:2012:MsgDef'],
              [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
            ];
      } else if (opts.schemaHint === 'iso2') {
        schemaOrder = sapHint
          ? [
              [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
              [this.iso2Grammars, 'urn:iso:15118:2:2013:MsgDef'],
            ]
          : [
              [this.iso2Grammars, 'urn:iso:15118:2:2013:MsgDef'],
              [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
            ];
      } else if (opts.schemaHint === 'iso20') {
        schemaOrder = [
          [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
          [this.iso20CommonGrammars, 'urn:iso:std:iso:15118:-20:CommonMessages'],
          [this.iso20DcGrammars, 'urn:iso:std:iso:15118:-20:DC'],
          [this.iso20AcGrammars, 'urn:iso:std:iso:15118:-20:AC'],
        ];
      } else {
        schemaOrder = sapHint
          ? [
              [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
              [this.iso2Grammars, 'urn:iso:15118:2:2013:MsgDef'],
              [this.dinGrammars, 'urn:din:70121:2012:MsgDef'],
            ]
          : [
              [this.iso2Grammars, 'urn:iso:15118:2:2013:MsgDef'],
              [this.dinGrammars, 'urn:din:70121:2012:MsgDef'],
              [this.sapGrammars, 'urn:iso:15118:2:2010:AppProtocol'],
            ];
      }

      for (const [grs, label] of schemaOrder) {
        if (!grs) continue;
        // Real chargers / OpenV2G predominantly use default (strict=false); try strict=false then strict=true
        for (const strictMode of [false, true]) {
          try {
            const hit = this._tryDecode(grs, exiStream, label, strictMode);
            if (hit) {
              decoded = hit;
              break;
            }
          } catch (err) {
            decodeErrors.push(`${label.split(':').pop()}(strict=${strictMode}): ${err?.message || err}`);
          }
        }
        if (decoded) break;
      }
    }

    if (!decoded) {
      const ptypeLabels = {
        0x8001: 'EXI V2G Message',
        0x8002: 'ISO 15118-20 Common',
        0x8003: 'ISO 15118-20 AC',
        0x8004: 'ISO 15118-20 DC',
        0x8005: 'ISO 15118-20 AC-DP',
        0x8006: 'ISO 15118-20 WPT',
      };
      const ptypeHex = `0x${pdu.payloadType.toString(16).padStart(4, '0')}`;
      const ptypeDesc = ptypeLabels[pdu.payloadType] || '';
      const errNote = decodeErrors.length
        ? decodeErrors.join(' | ')
        : `Unsupported PayloadType ${ptypeHex}${ptypeDesc ? ` (${ptypeDesc})` : ''}`;
      return {
        decodedOk: false,
        frame: frameNo,
        ts: Math.round(tsRel * 1e6) / 1e6,
        name: 'V2GTP_Frame',
        desc: `${pdu.decryptedFromTls ? '[TLS-Decrypted] ' : ''}Raw V2GTP payload (${payloadLen} B${ptypeDesc ? `, ${ptypeDesc}` : ''}) — ${errNote}`,
        direction: 'EV <-> EVSE',
        stage: 'Other',
        sport,
        dport,
        payload_bytes: payloadLen,
        full_hex: fullHex,
        header_len: 8,
        payload_label: pdu.decryptedFromTls ? 'Decrypted V2GTP Payload' : 'V2GTP Payload',
        hex_dump: formatHexDump(fullHex),
        raw_xml: '',
        params: {},
        v2g_params: {
          PayloadType: ptypeDesc ? `${ptypeHex} (${ptypeDesc})` : ptypeHex,
          EXI_Prefix: bytesToHex(exiBytes.subarray(0, 6)).toUpperCase(),
          ...(pdu.decryptedFromTls ? { DecryptedFromTLS: 'true' } : {}),
          DecodeError: errNote,
        },
        v2g_tree: [hdrNode],
        schema: '',
      };
    }

    const msgName = extractMessageName(decoded.handler.root);
    const flatParams = {};
    const numericSignals = {};
    const schemaWarnings = [];
    const rootTree = finalizeTreeNode(decoded.handler.root, flatParams, numericSignals, schemaWarnings);
    if (schemaWarnings.length) {
      flatParams._SchemaNote = schemaWarnings.join('; ');
    }

    // Preserve all offered AppProtocol entries on SupportedAppProtocolReq so SAP SchemaID selection is traceable
    let appProtocols = null;
    if (msgName === 'SupportedAppProtocolReq' && Array.isArray(rootTree.children)) {
      appProtocols = rootTree.children
        .filter((c) => c.name === 'AppProtocol' && Array.isArray(c.children))
        .map((c) => Object.fromEntries(c.children.filter((x) => x.value !== undefined).map((x) => [x.name, x.value])));
      if (appProtocols.length > 1) {
        flatParams.OfferedProtocols = appProtocols.map((p) => `${p.SchemaID}:${p.ProtocolNamespace}`).join(', ');
      }
    }

    // Compute synthesized target/present power if both voltage and bounded current are valid
    if (numericSignals.EV_TargetVoltage_V !== undefined && numericSignals.EV_TargetCurrent_A !== undefined) {
      const pt = Math.max(0, Number(((numericSignals.EV_TargetVoltage_V * numericSignals.EV_TargetCurrent_A) / 1000).toFixed(3)));
      if (withinSignalBounds('CalcPowerTarget_kW', pt)) numericSignals.CalcPowerTarget_kW = pt;
    }
    if (numericSignals.EVSE_PresentVoltage_V !== undefined && numericSignals.EVSE_PresentCurrent_A !== undefined) {
      const pp = Math.max(0, Number(((numericSignals.EVSE_PresentVoltage_V * numericSignals.EVSE_PresentCurrent_A) / 1000).toFixed(3)));
      if (withinSignalBounds('CalcPowerPresent_kW', pp)) numericSignals.CalcPowerPresent_kW = pp;
    }
    // Note: if EVSEPresentCurrent was an out-of-range sentinel (e.g. 32767) while voltage > 0, present power defaults to 0W when filtered
    if (numericSignals.EVSE_PresentVoltage_V !== undefined && numericSignals.EVSE_PresentCurrent_A === undefined && numericSignals.CalcPowerPresent_kW === undefined) {
      numericSignals.CalcPowerPresent_kW = 0;
    }

    const allowed = V2G_ALLOWED_SIGNALS[msgName];
    const filteredParams = {};
    for (const [k, v] of Object.entries(numericSignals)) {
      if (!allowed || allowed.has(k)) filteredParams[k] = v;
    }

    const direction = msgName.endsWith('Req')
      ? 'EV -> EVSE'
      : msgName.endsWith('Res') || msgName.endsWith('Response')
        ? 'EVSE -> EV'
        : 'EV <-> EVSE';

    return {
      decodedOk: true,
      frame: frameNo,
      ts: Math.round(tsRel * 1e6) / 1e6,
      name: msgName,
      desc: V2G_MSG_DESCRIPTIONS[msgName] || `${decoded.schemaLabel.includes('din:70121') ? 'DIN 70121' : decoded.schemaLabel.includes('15118:-20') ? 'ISO 15118-20' : 'ISO 15118-2'} ${msgName} frame.`,
      direction,
      stage: determineMsgStage(msgName),
      sport,
      dport,
      payload_bytes: payloadLen,
      session_id: flatParams.SessionID || '',
      schema: decoded.schemaLabel,
      validation: decoded.strict ? 'EXIficient.js Strict Schema' : 'EXIficient.js Default Schema',
      full_hex: fullHex,
      header_len: 8,
      payload_label: 'EXI Payload',
      hex_dump: formatHexDump(fullHex),
      raw_xml: decoded.handler.xmlParts.join(''),
      params: filteredParams,
      v2g_params: flatParams,
      ...(appProtocols ? { _appProtocols: appProtocols } : {}),
      v2g_tree: [hdrNode, rootTree],
    };
  }
}

export function determineMsgStage(msgName) {
  const m = (msgName || '').toLowerCase();
  if (m.startsWith('tls_')) return 'TLS';
  if (m.startsWith('cm_slac') || m.startsWith('cm_atten') || m.startsWith('cm_start_atten') || m.startsWith('cm_mnbc') || m.startsWith('cm_validate') || m.startsWith('cm_set_key') || m.startsWith('homeplug')) {
    return 'SLAC';
  }
  if (m.includes('sessionstop') || m.includes('welding')) return 'SessionStop';
  if (m.includes('currentdemand') || m.includes('chargeloop') || m.includes('metering') || m.includes('chargingstatus') || m.includes('powerdelivery')) return 'CurrentDemand';
  if (m.includes('precharge')) return 'PreCharge';
  if (m.includes('cablecheck')) return 'CableCheck';
  if (m.includes('servicediscovery') || m.includes('servicedetail') || m.includes('serviceselection') || m.includes('servicepaymentselection') || m.includes('paymentserviceselection')) return 'ServiceDiscovery';
  if (m.includes('chargeparameter') || m.includes('scheduleexchange') || m.includes('payment') || m.includes('auth') || m.includes('cert')) return 'ChargeParameter';
  if (m.includes('sessionsetup') || m.includes('supportedappprotocol') || m.includes('seccdiscovery')) return 'SessionSetup';
  return 'Other';
}
