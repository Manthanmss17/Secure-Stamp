import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateAccountUsername,
  PILOT_USERNAME_PRESETS,
  ROLE_CAPABILITY_GUIDE,
} from '../src/shared/security/accountValidation.js';

test('validateAccountUsername enforces format, uniqueness, and pilot detection', () => {
  const existing = ['pilot-ia', 'prof_alice'];

  assert.equal(validateAccountUsername('a', existing).valid, false);
  assert.equal(validateAccountUsername('bad user', existing).valid, false);
  assert.equal(validateAccountUsername('bad/user', existing).valid, false);
  assert.equal(validateAccountUsername('prof_alice', existing).valid, false);
  assert.equal(validateAccountUsername('PROF_ALICE', existing).isDuplicate, true);

  const pilotOk = validateAccountUsername('pilot-coe', existing);
  assert.equal(pilotOk.valid, true);
  assert.equal(pilotOk.isPilot, true);

  const prodOk = validateAccountUsername('prof_sharma', existing);
  assert.equal(prodOk.valid, true);
  assert.equal(prodOk.isPilot, false);
});

test('PILOT_USERNAME_PRESETS never stores any password and covers all 5 roles cleanly', () => {
  assert.equal(PILOT_USERNAME_PRESETS.length, 5);
  for (const preset of PILOT_USERNAME_PRESETS) {
    assert.ok(preset.username.startsWith('pilot-'));
    assert.equal('password' in preset, false);
    assert.ok(ROLE_CAPABILITY_GUIDE[preset.role]);
  }
});
