# Independent Re-Verification Prompt (Fresh Model Session — SecureStamp `secure-stamp2`)

Run this prompt in a **brand-new session using a different model** than the session that implemented `T1`–`T5`. Treat all claims in `docs/AUDIT_REPORT.md` and `docs/ARCHITECTURE.md` as unproven until independently verified by commands you execute yourself.

---

## 0. Rules
- Read-only verification + tests/scratch scripts only; do not modify production code unless reporting an explicit failure.
- Never touch real `.env`, `./keys/`, `./vault.db`, uncommitted `question_segmenter.py`, or `docs/SCAN_REPORT_PART2.md`.
- Keep `tests/offline_guard.py` active; never connect to live Supabase or print secrets / decrypted question text.
- Never run `scripts/rotate_and_migrate_d1b.py --execute` on the real vault.

---

## 1. Tasks (Execute in Order)

1. **Diff & Boundary Audit (`T1`–`T5` commits):**
   - Run `git log --oneline -n 10` and review diffs across `T1`, `T2-A/B/C`, `T3`, `T4`, and `T5`.
   - Verify `SECURESTAMP_ENV` unset, `""`, `"PROD"`, `"production"`, `"staging"` all start in **fail-closed production mode** (refuses boot without `liboqs`, enforces `Secure` cookies, disables Layer-3 text watermark & test preview, enables HSTS & strict CSRF origin enforcement).
   - Verify `backend/` contains **zero** imports of `station_agent` or `edge_node` (and zero hardware routes `/printers`, `/print`, `/flush-dram`, `/stop-apps` in `backend.app.main:app` routes/OpenAPI).
   - Confirm `edge_node/` no longer exists and root `server.py` has no duplicated endpoint definitions.

2. **Independent Route-Auth & 20-Attack Red-Team Run:**
   - Write your **own** short scratch script iterating live FastAPI routes on BOTH `backend.app.main:app` AND `station_agent.api:station_app`, sending unauthenticated, wrong-role, expired, and `alg=none` requests to every non-public route (expect 401/403). Verify public routes allowlist (`/api/v1/health*`, `/api/v1/auth/login`, `/api/v1/auth/institute-admin/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`, `/api/v1/operator/login`, OpenAPI docs if enabled).
   - Re-run all 20 adversarial scenarios from v4 Phase C (forged secrets, CSRF missing/foreign Origin, refresh reuse + family revocation, IDOR, `..`/`%2e%2e` path traversal into `DELETE /api/v1/forensics/{id}`, spoofed `X-Forwarded-For`/`X-Client-Target`/`X-Station-Assertion`, station enrollment privilege checks, signed job tampering, 20-thread single-use lock race, audit log truncation + deleted `.head.json`, upload/PDF/DOCX bombs, `GLM_OCR_ENDPOINT` SSRF, SQLi fuzz, mass assignment, malformed JSON 4xx, mid-print WAL crash recovery block, Emergency Freeze `423`, brute-force `429` despite rotating `XFF`, canary absence on disk/logs).

3. **Mutation Probes (>= 15 Distinct Security IDs):**
   - In a throwaway copy in `%TEMP%` (never mutating the working repo), temporarily re-introduce the original bug for **at least 15** distinct IDs below and confirm existing tests FAIL when broken:
     `F-01`, `S1`, `S2`, `S3`, `S4`, `S5`, `S6`, `S7`, `S8`, `S9`, `S13`, `W-01`, `J-01`, `A-01`, `F-03`, `F-04`, `U5`, `U9`, `T1`, `D1(B)`.
   - Record test name + failure output for each probe.

4. **Frontend, Dependency & E2E Check:**
   - Run `python -m unittest discover -s tests` (verify `tests/e2e/test_t4_full_role_workflows.py` executes end-to-end offline with zero PDFs created in `out/` or temp).
   - Run `npx oxlint src`, `VITE_API_URL=https://api.example.test VITE_TARGET=web npm run build`, and `VITE_TARGET=desktop npm run build` inside `frontend/`; grep `frontend/dist/` for `localhost:8000`, `supabase.co`, `service_role`, or `1234`.
   - Verify `requirements.txt`, `requirements.lock.txt`, and `frontend/package-lock.json` integrity hashes.

---

## 2. Output

Produce a concise sign-off addendum or updated `docs/VERIFICATION_REPORT.md`:
1. Verification result per item (PASS / FAIL + exact command output).
2. Table of all >= 15 mutation probes.
3. Any claims in `docs/AUDIT_REPORT.md` / `docs/ARCHITECTURE.md` found inaccurate or overstated.
4. Updated Go / No-Go verdict (remember online blockers in `docs/HUMAN_TODO.md` stay open until human execution; **never declare the system "secure"**).
