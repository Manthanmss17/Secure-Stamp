import test from 'node:test';
import assert from 'node:assert/strict';
import { encodeQrMatrix } from '../src/shared/ui/qrEncoder.js';

test('encodeQrMatrix produces valid finder patterns for small and 1900-byte station bundles', () => {
  const small = encodeQrMatrix('HELLO-SECURESTAMP');
  assert.equal(small.version, 1);
  assert.equal(small.size, 21);
  assert.equal(small.matrix[0][0], 1);
  assert.equal(small.matrix[3][3], 1);
  assert.equal(small.matrix[small.size - 8][8], 1);

  const bigPayload = JSON.stringify({
    station_id: 'sta-pilot-01',
    operator_username: 'pilot-operator-1',
    mlkem_public_key_b64: 'A'.repeat(1580),
    station_auth_pubkey_b64: 'B'.repeat(44),
    fingerprint_sha256: '0'.repeat(64),
  });
  const big = encodeQrMatrix(bigPayload);
  assert.ok(big.version >= 30 && big.version <= 40, `Expected v30..40, got ${big.version}`);
  assert.equal(big.matrix.length, big.size);
  assert.equal(big.matrix[0][0], 1);
  assert.equal(big.matrix[0][big.size - 1], 1);
  assert.equal(big.matrix[big.size - 1][0], 1);
});
