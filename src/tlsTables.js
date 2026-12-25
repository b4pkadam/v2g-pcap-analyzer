/**
 * IANA TLS parameter lookup tables (versions, cipher suites, extensions,
 * named groups, signature algorithms, EC point formats, PSK modes).
 */

export const TLS_VERSION_LABELS = {
  0x0300: 'SSL 3.0',
  0x0301: 'TLS 1.0',
  0x0302: 'TLS 1.1',
  0x0303: 'TLS 1.2',
  0x0304: 'TLS 1.3',
};

export const TLS_HANDSHAKE_NAMES = {
  0x00: 'HelloRequest',
  0x01: 'ClientHello',
  0x02: 'ServerHello',
  0x04: 'NewSessionTicket',
  0x08: 'EncryptedExtensions',
  0x0b: 'Certificate',
  0x0c: 'ServerKeyExchange',
  0x0d: 'CertificateRequest',
  0x0e: 'ServerHelloDone',
  0x0f: 'CertificateVerify',
  0x10: 'ClientKeyExchange',
  0x14: 'Finished',
  0x18: 'KeyUpdate',
};

export const TLS_ALERT_DESCRIPTIONS = {
  0: 'close_notify',
  10: 'unexpected_message',
  20: 'bad_record_mac',
  21: 'decryption_failed',
  22: 'record_overflow',
  40: 'handshake_failure',
  42: 'bad_certificate',
  43: 'unsupported_certificate',
  44: 'certificate_revoked',
  45: 'certificate_expired',
  46: 'certificate_unknown',
  47: 'illegal_parameter',
  48: 'unknown_ca',
  49: 'access_denied',
  50: 'decode_error',
  51: 'decrypt_error',
  70: 'protocol_version',
  71: 'insufficient_security',
  80: 'internal_error',
  90: 'user_canceled',
  109: 'missing_extension',
  110: 'unsupported_extension',
  112: 'unrecognized_name',
  116: 'certificate_required',
  120: 'no_application_protocol',
};

export const TLS_EXTENSION_NAMES = {
  0x0000: 'server_name',
  0x0001: 'max_fragment_length',
  0x0005: 'status_request',
  0x000a: 'supported_groups',
  0x000b: 'ec_point_formats',
  0x000d: 'signature_algorithms',
  0x000f: 'heartbeat',
  0x0010: 'application_layer_protocol_negotiation',
  0x0012: 'signed_certificate_timestamp',
  0x0015: 'padding',
  0x0016: 'encrypt_then_mac',
  0x0017: 'extended_master_secret',
  0x001c: 'record_size_limit',
  0x0023: 'session_ticket',
  0x0029: 'pre_shared_key',
  0x002a: 'early_data',
  0x002b: 'supported_versions',
  0x002c: 'cookie',
  0x002d: 'psk_key_exchange_modes',
  0x002f: 'certificate_authorities',
  0x0031: 'post_handshake_auth',
  0x0032: 'signature_algorithms_cert',
  0x0033: 'key_share',
  0xff01: 'renegotiation_info',
};

export const TLS_NAMED_GROUPS = {
  0x0017: 'secp256r1',
  0x0018: 'secp384r1',
  0x0019: 'secp521r1',
  0x001a: 'brainpoolP256r1',
  0x001b: 'brainpoolP384r1',
  0x001c: 'brainpoolP512r1',
  0x001d: 'x25519',
  0x001e: 'x448',
  0x001f: 'brainpoolP256r1tls13',
  0x0020: 'brainpoolP384r1tls13',
  0x0021: 'brainpoolP512r1tls13',
  0x0100: 'ffdhe2048',
  0x0101: 'ffdhe3072',
  0x0102: 'ffdhe4096',
  0x0103: 'ffdhe6144',
  0x0104: 'ffdhe8192',
  0x0200: 'MLKEM512',
  0x0201: 'MLKEM768',
  0x0202: 'MLKEM1024',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024',
};

export const TLS_SIGNATURE_ALGORITHMS = {
  0x0201: 'rsa_pkcs1_sha1',
  0x0203: 'ecdsa_sha1',
  0x0401: 'rsa_pkcs1_sha256',
  0x0403: 'ecdsa_secp256r1_sha256',
  0x0501: 'rsa_pkcs1_sha384',
  0x0503: 'ecdsa_secp384r1_sha384',
  0x0601: 'rsa_pkcs1_sha512',
  0x0603: 'ecdsa_secp521r1_sha512',
  0x0804: 'rsa_pss_rsae_sha256',
  0x0805: 'rsa_pss_rsae_sha384',
  0x0806: 'rsa_pss_rsae_sha512',
  0x0807: 'ed25519',
  0x0808: 'ed448',
  0x0809: 'rsa_pss_pss_sha256',
  0x080a: 'rsa_pss_pss_sha384',
  0x080b: 'rsa_pss_pss_sha512',
  0x081a: 'ecdsa_brainpoolP256r1tls13_sha256',
  0x081b: 'ecdsa_brainpoolP384r1tls13_sha384',
  0x081c: 'ecdsa_brainpoolP512r1tls13_sha512',
  0x0904: 'mldsa44',
  0x0905: 'mldsa65',
  0x0906: 'mldsa87',
};

export const TLS_EC_POINT_FORMATS = {
  0: 'uncompressed',
  1: 'ansiX962_compressed_prime',
  2: 'ansiX962_compressed_char2',
};

export const TLS_PSK_MODES = {
  0: 'psk_ke',
  1: 'psk_dhe_ke',
};

export const TLS_COMPRESSION_METHODS = {
  0: 'null',
  1: 'DEFLATE',
};

export const TLS_CIPHER_SUITES = {
  // TLS 1.3
  0x1301: { name: 'TLS_AES_128_GCM_SHA256', tls13: true, mode: 'gcm', keyLen: 16, ivLen: 12, hash: 'SHA-256' },
  0x1302: { name: 'TLS_AES_256_GCM_SHA384', tls13: true, mode: 'gcm', keyLen: 32, ivLen: 12, hash: 'SHA-384' },
  0x1303: { name: 'TLS_CHACHA20_POLY1305_SHA256', tls13: true, mode: 'chacha', keyLen: 32, ivLen: 12, hash: 'SHA-256' },
  // TLS 1.2 AEAD (GCM)
  0xc02b: { name: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', tls13: false, mode: 'gcm', keyLen: 16, ivLen: 4, hash: 'SHA-256' },
  0xc02c: { name: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', tls13: false, mode: 'gcm', keyLen: 32, ivLen: 4, hash: 'SHA-384' },
  0xc02f: { name: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', tls13: false, mode: 'gcm', keyLen: 16, ivLen: 4, hash: 'SHA-256' },
  0xc030: { name: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', tls13: false, mode: 'gcm', keyLen: 32, ivLen: 4, hash: 'SHA-384' },
  0x009c: { name: 'TLS_RSA_WITH_AES_128_GCM_SHA256', tls13: false, mode: 'gcm', keyLen: 16, ivLen: 4, hash: 'SHA-256' },
  0x009d: { name: 'TLS_RSA_WITH_AES_256_GCM_SHA384', tls13: false, mode: 'gcm', keyLen: 32, ivLen: 4, hash: 'SHA-384' },
  // TLS 1.2 CBC (SHA-256 / SHA-384)
  0xc023: { name: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256', tls13: false, mode: 'cbc', keyLen: 16, macLen: 32, ivLen: 16, macHash: 'SHA-256', prfHash: 'SHA-256' },
  0xc024: { name: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384', tls13: false, mode: 'cbc', keyLen: 32, macLen: 48, ivLen: 16, macHash: 'SHA-384', prfHash: 'SHA-384' },
  0xc027: { name: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', tls13: false, mode: 'cbc', keyLen: 16, macLen: 32, ivLen: 16, macHash: 'SHA-256', prfHash: 'SHA-256' },
  0xc028: { name: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', tls13: false, mode: 'cbc', keyLen: 32, macLen: 48, ivLen: 16, macHash: 'SHA-384', prfHash: 'SHA-384' },
  0x003c: { name: 'TLS_RSA_WITH_AES_128_CBC_SHA256', tls13: false, mode: 'cbc', keyLen: 16, macLen: 32, ivLen: 16, macHash: 'SHA-256', prfHash: 'SHA-256' },
  0x003d: { name: 'TLS_RSA_WITH_AES_256_CBC_SHA384', tls13: false, mode: 'cbc', keyLen: 32, macLen: 48, ivLen: 16, macHash: 'SHA-384', prfHash: 'SHA-384' },
  // TLS 1.2 CBC (SHA-1)
  0xc009: { name: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA', tls13: false, mode: 'cbc', keyLen: 16, macLen: 20, ivLen: 16, macHash: 'SHA-1', prfHash: 'SHA-256' },
  0xc00a: { name: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA', tls13: false, mode: 'cbc', keyLen: 32, macLen: 20, ivLen: 16, macHash: 'SHA-1', prfHash: 'SHA-256' },
  0xc013: { name: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', tls13: false, mode: 'cbc', keyLen: 16, macLen: 20, ivLen: 16, macHash: 'SHA-1', prfHash: 'SHA-256' },
  0xc014: { name: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA', tls13: false, mode: 'cbc', keyLen: 32, macLen: 20, ivLen: 16, macHash: 'SHA-1', prfHash: 'SHA-256' },
  0x002f: { name: 'TLS_RSA_WITH_AES_128_CBC_SHA', tls13: false, mode: 'cbc', keyLen: 16, macLen: 20, ivLen: 16, macHash: 'SHA-1', prfHash: 'SHA-256' },
  0x0035: { name: 'TLS_RSA_WITH_AES_256_CBC_SHA', tls13: false, mode: 'cbc', keyLen: 32, macLen: 20, ivLen: 16, macHash: 'SHA-1', prfHash: 'SHA-256' },
};

export function hexId(n, width = 4) {
  return `0x${n.toString(16).padStart(width, '0')}`;
}
