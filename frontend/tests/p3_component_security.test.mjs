import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(__dirname, '../src');

test('web portal isolation: StationSetupWizard and PrinterSetupHelper are only imported by PrintOperatorPortal', () => {
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(p);
      else if (/\.(js|jsx)$/.test(ent.name)) files.push(p);
    }
  };
  walk(SRC_ROOT);

  for (const f of files) {
    const rel = path.relative(SRC_ROOT, f).replace(/\\/g, '/');
    const txt = fs.readFileSync(f, 'utf8');
    if (rel !== 'features/operator/PrintOperatorPortal.jsx' && rel !== 'features/operator/StationSetupWizard.jsx') {
      assert.ok(!txt.includes('StationSetupWizard'), `${rel} must not import StationSetupWizard`);
    }
    if (rel !== 'features/operator/PrintOperatorPortal.jsx' && rel !== 'features/operator/PrinterSetupHelper.jsx') {
      assert.ok(!txt.includes('PrinterSetupHelper'), `${rel} must not import PrinterSetupHelper`);
    }
    assert.ok(!txt.includes('INSTITUTE_ADMIN_PASSWORD'), `${rel} must never reference bootstrap password env`);
  }
});

test('errorMapper covers every required HTTP error class cleanly', async () => {
  const { mapHttpError, normalizeThrownError } = await import('../src/shared/api/errorMapper.js');
  for (const status of [401, 403, 409, 410, 423, 429, 500, 503]) {
    const opts = status === 429 ? { retryAfterHeader: '12' } : {};
    const err = mapHttpError(status, { detail: `synthetic-${status}` }, opts);
    assert.equal(err.status, status);
    assert.ok(err.userMessage.length > 5, `Missing userMessage for ${status}`);
    assert.ok(err.nextStep.length > 5, `Missing nextStep for ${status}`);
    if (status === 429) assert.equal(err.retryAfterSeconds, 12);
    const norm = normalizeThrownError(err);
    assert.equal(norm.status, status);
  }
});
