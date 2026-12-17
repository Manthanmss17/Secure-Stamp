import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluatePasswordPolicy,
  generateCompliantPassword,
} from '../src/shared/security/passwordPolicy.js';

test('evaluatePasswordPolicy enforces length, username, pilot, denylist, and diff rules', () => {
  const shortRes = evaluatePasswordPolicy('Ab1!short', { username: 'faculty1' });
  assert.equal(shortRes.valid, false);
  assert.equal(shortRes.checks.minLength, false);

  const userRes = evaluatePasswordPolicy('MyStrong#Tiger99', { username: 'faculty1' });
  // 'faculty1' lowercase exact match fails username rule
  assert.equal(evaluatePasswordPolicy('abc_faculty1_Pass!9', { username: 'faculty1' }).checks.noUsername, false);
  assert.equal(userRes.checks.noUsername, true);

  const pilotRes = evaluatePasswordPolicy('SecurePilotKey#2026!', { username: 'alice' });
  assert.equal(pilotRes.valid, false);
  assert.equal(pilotRes.checks.noPilotPattern, false);

  const denyRes = evaluatePasswordPolicy('password1234', { username: 'alice' });
  assert.equal(denyRes.valid, false);
  assert.equal(denyRes.checks.notCommonDefault, false);

  const sameRes = evaluatePasswordPolicy('Unique#Tiger9922!', {
    username: 'alice',
    currentPassword: 'Unique#Tiger9922!',
  });
  assert.equal(sameRes.valid, false);
  assert.equal(sameRes.checks.differsFromCurrent, false);

  const okRes = evaluatePasswordPolicy('Xk9#BlueMtn!2026', {
    username: 'pilot-ia',
    currentPassword: 'OldPassword#9988',
  });
  assert.equal(okRes.valid, true);
  assert.equal(okRes.strength, 'Strong');
});

test('generateCompliantPassword always produces valid passwords without pilot or username', () => {
  for (const uname of ['pilot-ia', 'pilot-operator-1', 'teacher_alice', 'coe']) {
    const pw = generateCompliantPassword(uname);
    assert.ok(pw.length >= 16);
    assert.ok(!pw.toLowerCase().includes('pilot'));
    assert.ok(!pw.toLowerCase().includes(uname.toLowerCase()));
    const check = evaluatePasswordPolicy(pw, { username: uname });
    assert.equal(check.valid, true, `Generated invalid password for ${uname}: ${JSON.stringify(check)}`);
  }
});
