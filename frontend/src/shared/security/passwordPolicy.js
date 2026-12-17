/**
 * Client-side mirror of backend validate_account_password (P2.2 / P2.3).
 * Authoritative validation stays enforced server-side.
 */

const DENYLIST_EXACT = new Set([
  'password',
  'password123',
  'password1234',
  'admin123',
  'admin1234',
  'admin123456',
  'admin1234567',
  'qwerty123456',
  'letmein12345',
  'welcome12345',
  'changeme1234',
  'securestamp',
  'institute_admin',
  '123456789012',
]);

const BANNED_BASES = new Set([
  'password',
  'admin',
  'qwerty',
  'changeme',
  'welcome',
  'letmein',
  'default',
  'test',
  'instituteadmin',
  'coechief',
]);

export function evaluatePasswordPolicy(password, { username = '', currentPassword = null } = {}) {
  const raw = String(password || '');
  const trimmed = raw.trim();
  const low = raw.toLowerCase();
  const cleanLow = trimmed.toLowerCase();
  const alphaBase = cleanLow.replace(/[^a-z]/g, '');
  const uname = String(username || '').trim().toLowerCase();

  const checks = {
    minLength: trimmed.length >= 12,
    noUsername: !uname || !low.includes(uname),
    noPilotPattern: !low.includes('pilot'),
    notCommonDefault: Boolean(trimmed) && !DENYLIST_EXACT.has(cleanLow) && !BANNED_BASES.has(alphaBase),
    differsFromCurrent: currentPassword === null || currentPassword === undefined ? true : raw !== String(currentPassword),
  };

  const valid = Object.values(checks).every(Boolean);
  let variety = 0;
  if (/[A-Z]/.test(raw)) variety += 1;
  if (/[a-z]/.test(raw)) variety += 1;
  if (/[0-9]/.test(raw)) variety += 1;
  if (/[^A-Za-z0-9\s]/.test(raw)) variety += 1;

  let strength = 'Weak';
  if (valid && trimmed.length >= 14 && variety >= 3) {
    strength = 'Strong';
  } else if (checks.minLength && variety >= 2 && valid) {
    strength = 'Fair';
  }

  return { valid, checks, strength, variety };
}

function _randomIndex(max) {
  const arr = new Uint32Array(1);
  globalThis.crypto.getRandomValues(arr);
  return arr[0] % max;
}

export function generateCompliantPassword(username = '', length = 16) {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#%^&*-_=+';
  const all = upper + lower + digits + symbols;
  const parts = String(username || '')
    .trim()
    .toLowerCase()
    .replace(/_/g, '-')
    .split('-')
    .filter((p) => p.length >= 3);

  for (let attempt = 0; attempt < 120; attempt += 1) {
    const chars = [
      upper[_randomIndex(upper.length)],
      lower[_randomIndex(lower.length)],
      digits[_randomIndex(digits.length)],
      symbols[_randomIndex(symbols.length)],
    ];
    while (chars.length < Math.max(12, length)) {
      chars.push(all[_randomIndex(all.length)]);
    }
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = _randomIndex(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    const candidate = chars.join('');
    const candLow = candidate.toLowerCase();
    if (parts.some((p) => candLow.includes(p))) continue;
    if (evaluatePasswordPolicy(candidate, { username }).valid) {
      return candidate;
    }
  }
  throw new Error('Unable to generate policy-compliant password.');
}
