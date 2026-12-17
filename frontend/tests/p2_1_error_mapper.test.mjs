import test from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, mapHttpError, extractRetryAfterSeconds } from '../src/shared/api/errorMapper.js';

test('extractRetryAfterSeconds parses integer header or detail fallback', () => {
  assert.equal(extractRetryAfterSeconds('12', {}), 12);
  assert.equal(extractRetryAfterSeconds(null, { retry_after: 9 }), 9);
  assert.equal(extractRetryAfterSeconds(null, {}), 15);
});

test('mapHttpError classifies 401, 403, 409, 423, 429, and 5xx cleanly', () => {
  const e401 = mapHttpError(401, { detail: 'Token expired' });
  assert.ok(e401 instanceof ApiError);
  assert.equal(e401.status, 401);
  assert.match(e401.userMessage, /session has expired/i);

  const e403pw = mapHttpError(403, { detail: 'Password change required before accessing this route.' });
  assert.equal(e403pw.code, 'MUST_CHANGE_PASSWORD');

  const e403role = mapHttpError(403, { detail: 'Separation of Duties: proposer cannot approve.' });
  assert.equal(e403role.code, 'FORBIDDEN');
  assert.match(e403role.nextStep, /right role|different human/i);

  const e409 = mapHttpError(409, { detail: 'Duplicate Gate Blocked' });
  assert.equal(e409.status, 409);
  assert.match(e409.nextStep, /duplicate|locked|existing/i);

  const e423 = mapHttpError(423, { detail: 'Emergency Print Freeze is ACTIVE' });
  assert.equal(e423.status, 423);
  assert.match(e423.userMessage, /freeze|locked/i);

  const e429 = mapHttpError(429, { detail: 'Too many requests' }, { retryAfterHeader: '18' });
  assert.equal(e429.status, 429);
  assert.equal(e429.retryAfterSeconds, 18);

  const e500 = mapHttpError(502, { detail: 'Bad Gateway' });
  assert.equal(e500.status, 502);
  assert.match(e500.nextStep, /health/i);
});
