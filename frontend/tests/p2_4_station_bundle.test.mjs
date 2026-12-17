import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeFingerprintHex,
  compareFingerprints,
  parseStationPublicBundle,
} from '../src/shared/security/stationBundle.js';

const SAMPLE_FP = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

test('parseStationPublicBundle accepts valid public bundle and rejects secret fields', () => {
  const valid = parseStationPublicBundle(JSON.stringify({
    station_id: 'STA-PILOT-01',
    operator_username: 'pilot-operator-1',
    mlkem_public_key_b64: 'AAAA',
    station_auth_pubkey_b64: 'BBBB',
    fingerprint_sha256: SAMPLE_FP.toUpperCase(),
  }));
  assert.equal(valid.ok, true);
  assert.equal(valid.bundle.station_id, 'sta-pilot-01');
  assert.equal(valid.bundle.fingerprint_sha256, SAMPLE_FP);

  const rejected = parseStationPublicBundle({
    station_id: 'sta-pilot-01',
    mlkem_public_key_b64: 'AAAA',
    wrapped_sk: { ciphertext: 'secret' },
  });
  assert.equal(rejected.ok, false);
  assert.match(rejected.error, /Security block/i);
});

test('compareFingerprints normalizes spaces/colons and requires full 64-hex exact match', () => {
  const formatted = SAMPLE_FP.match(/.{1,8}/g).join(' : ').toUpperCase();
  assert.equal(normalizeFingerprintHex(formatted), SAMPLE_FP);
  assert.equal(compareFingerprints(SAMPLE_FP, formatted).matched, true);

  const offByOne = `${SAMPLE_FP.slice(0, 63)}0`;
  const cmp = compareFingerprints(SAMPLE_FP, offByOne);
  assert.equal(cmp.matched, false);
  assert.equal(cmp.matchedPrefix, 63);
});
