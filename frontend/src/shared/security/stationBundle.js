const FORBIDDEN_SECRET_FIELDS = new Set([
  'sk',
  'secret_key',
  'secret_key_b64',
  'encrypted_sk',
  'wrapped_sk',
  'private_key',
  'private_key_b64',
  'passphrase',
  'password',
  'ciphertext',
  'ed25519_private_key',
]);

export function normalizeFingerprintHex(raw = '') {
  return String(raw || '')
    .toLowerCase()
    .replace(/[\s:\-_]/g, '');
}

export function compareFingerprints(expectedHex = '', typedRaw = '') {
  const expected = normalizeFingerprintHex(expectedHex);
  const typed = normalizeFingerprintHex(typedRaw);
  const isHex = /^[0-9a-f]*$/.test(typed);
  let matchedPrefix = 0;
  for (let i = 0; i < Math.min(expected.length, typed.length); i += 1) {
    if (expected[i] !== typed[i]) break;
    matchedPrefix += 1;
  }
  const lengthOk = typed.length === 64 && expected.length === 64;
  return {
    typed,
    expectedLength: expected.length,
    typedLength: typed.length,
    isHex,
    lengthOk,
    matchedPrefix,
    matched: Boolean(isHex && lengthOk && expected === typed),
  };
}

export function parseStationPublicBundle(input) {
  let obj = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) {
      return { ok: false, error: 'Paste the public bundle JSON or upload a .pub.json file from the station.' };
    }
    try {
      obj = JSON.parse(trimmed);
    } catch {
      return { ok: false, error: 'Invalid JSON format. Export or copy the station public bundle JSON again.' };
    }
  }

  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, error: 'Public bundle must be a JSON object.' };
  }

  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_SECRET_FIELDS.has(key.toLowerCase()) && obj[key] != null && String(obj[key]).trim() !== '') {
      return {
        ok: false,
        error: `Security block: public bundle must never contain secret/private key field "${key}". Only export public keys from the station.`,
      };
    }
  }

  const stationId = String(obj.station_id || '').trim().toLowerCase();
  const operatorUsername = String(obj.operator_username || '').trim().toLowerCase();
  const mlkemPublicKeyB64 = String(obj.mlkem_public_key_b64 || '').trim();
  const stationAuthPubkeyB64 = String(obj.station_auth_pubkey_b64 || '').trim();
  const fingerprintSha256 = normalizeFingerprintHex(obj.fingerprint_sha256 || '');

  if (!stationId || !/^[a-z0-9][a-z0-9._-]{1,62}$/.test(stationId)) {
    return {
      ok: false,
      error: 'station_id must be 2-63 lowercase letters, digits, dots, underscores, or hyphens (no spaces).',
    };
  }
  if (!mlkemPublicKeyB64) {
    return { ok: false, error: 'mlkem_public_key_b64 is missing from the public bundle.' };
  }
  if (fingerprintSha256 && !/^[0-9a-f]{64}$/.test(fingerprintSha256)) {
    return { ok: false, error: 'fingerprint_sha256 must be a 64-character hexadecimal SHA-256 digest.' };
  }

  return {
    ok: true,
    bundle: {
      station_id: stationId,
      operator_username: operatorUsername,
      mlkem_public_key_b64: mlkemPublicKeyB64,
      station_auth_pubkey_b64: stationAuthPubkeyB64,
      fingerprint_sha256: fingerprintSha256,
    },
  };
}
