/**
 * Parser for NSS SSLKEYLOGFILE formatted TLS 1.2 / TLS 1.3 decryption secrets.
 * Supports deduplication, comments, and embedded PCAPNG DSB key log blocks.
 */

const TLS13_LABELS = new Set([
  'CLIENT_EARLY_TRAFFIC_SECRET',
  'CLIENT_HANDSHAKE_TRAFFIC_SECRET',
  'SERVER_HANDSHAKE_TRAFFIC_SECRET',
  'CLIENT_TRAFFIC_SECRET_0',
  'SERVER_TRAFFIC_SECRET_0',
  'EARLY_EXPORTER_SECRET',
  'EXPORTER_SECRET',
]);

function isHex(str) {
  return typeof str === 'string' && str.length > 0 && str.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(str);
}

export function hexToBytes(hex) {
  if (!isHex(hex)) return new Uint8Array(0);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function createEmptyKeyLog() {
  return {
    tls12MasterSecrets: new Map(), // clientRandomHex(64) -> Uint8Array(48)
    tls13Secrets: new Map(),       // clientRandomHex(64) -> { [LABEL]: Uint8Array }
    clientRandomCount: 0,
    entryCount: 0,
  };
}

/**
 * Parse one or more NSS SSLKEYLOGFILE text strings into a structured lookup object.
 */
export function parseTlsKeyLog(text) {
  const keyLog = createEmptyKeyLog();
  if (!text || typeof text !== 'string') return keyLog;

  const lines = text.split(/\r?\n/);
  const seenRandoms = new Set();

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 3) continue;

    const label = parts[0];
    const clientRandom = parts[1].toLowerCase();
    const secretHex = parts[2].toLowerCase();

    // TLS client_random is always 32 bytes (64 hex chars)
    if (clientRandom.length !== 64 || !isHex(clientRandom) || !isHex(secretHex)) continue;

    if (label === 'CLIENT_RANDOM') {
      // Ignore non-48-byte dummy entries (TLS 1.2 master_secret is always 48 bytes / 96 hex chars)
      if (secretHex.length !== 96) continue;
      if (!keyLog.tls12MasterSecrets.has(clientRandom)) {
        keyLog.tls12MasterSecrets.set(clientRandom, hexToBytes(secretHex));
        seenRandoms.add(clientRandom);
        keyLog.entryCount += 1;
      }
      continue;
    }

    if (TLS13_LABELS.has(label)) {
      // TLS 1.3 traffic secrets are 32 bytes (SHA-256) or 48 bytes (SHA-384)
      if (secretHex.length !== 64 && secretHex.length !== 96) continue;
      let bucket = keyLog.tls13Secrets.get(clientRandom);
      if (!bucket) {
        bucket = {};
        keyLog.tls13Secrets.set(clientRandom, bucket);
      }
      if (!bucket[label]) {
        bucket[label] = hexToBytes(secretHex);
        seenRandoms.add(clientRandom);
        keyLog.entryCount += 1;
      }
    }
  }

  keyLog.clientRandomCount = seenRandoms.size;
  return keyLog;
}

/**
 * Merge multiple parsed key log objects (later entries fill any missing labels).
 */
export function mergeTlsKeyLogs(...logs) {
  const merged = createEmptyKeyLog();
  const seenRandoms = new Set();

  for (const log of logs) {
    if (!log) continue;
    for (const [cr, ms] of log.tls12MasterSecrets || []) {
      if (!merged.tls12MasterSecrets.has(cr)) {
        merged.tls12MasterSecrets.set(cr, ms);
        merged.entryCount += 1;
      }
      seenRandoms.add(cr);
    }
    for (const [cr, bucket] of log.tls13Secrets || []) {
      let target = merged.tls13Secrets.get(cr);
      if (!target) {
        target = {};
        merged.tls13Secrets.set(cr, target);
      }
      for (const [lbl, val] of Object.entries(bucket)) {
        if (!target[lbl]) {
          target[lbl] = val;
          merged.entryCount += 1;
        }
      }
      seenRandoms.add(cr);
    }
  }

  merged.clientRandomCount = seenRandoms.size;
  return merged;
}

export function hasAnyTlsKeys(keyLog) {
  return Boolean(keyLog && keyLog.entryCount > 0);
}

/**
 * Heuristic to detect whether a dropped/selected text file looks like an NSS SSLKEYLOGFILE.
 */
export function looksLikeKeyLogText(text) {
  if (!text || typeof text !== 'string') return false;
  return /(?:^|\n)\s*(?:CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET)\s+[0-9a-fA-F]{64}\s+[0-9a-fA-F]{64,96}/.test(text);
}
