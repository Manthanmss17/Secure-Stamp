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

3. **Mutation Probes (>= 26 Distinct Security & Hardening IDs):**
   - In a throwaway copy in `%TEMP%` (never mutating the working repo), temporarily re-introduce bugs for **at least 26** distinct probes:
     - **Baseline regression probes (>= 12):** choose across `F-01`, `S1`, `S2`, `S3`, `S4`, `S5`, `S7`, `S8`, `S9`, `J-01`, `A-01`, `F-04`, `U5`, `U9`, `D1(B)`.
     - **F1–F9, V1–V5 & Offline-Guard probes (>= 8 required):** explicitly mutate items from the v9–v10 scope below (`accounts_inventory` import isolation, runtime `/tmp` path creation for `--read-only`, Postgres audit >1,000 pagination/hash type, `must_change_password` `403` enforcement / password policy, CIDR `TRUSTED_PROXY_IPS` matching / Nginx rate-limit regex, `VITE_TARGET=web` `PrintOperatorPortal` exclusion, `report_metrics.py --check` drift failure, `pilot_cleanup.py` non-pilot DB refusal or `DELETE /institute-admin/users/{username}` pilot-only check, `database.py` bounded Postgres partition timeout, and `tests/offline_guard.py` outbound network blocking).
     - **v11 UI/UX, Station Custody & Launcher probes (>= 6 required):** mutate `POST /api/v1/stations/{id}/reject` (`require_station_approver` or password re-entry), `POST /approve` or `/revoke` password re-entry or 24h pending TTL check, `station_agent` loopback-only / role guard on `/api/v1/operator/station/{local-info,setup,unlock,lock,sign-assertion}`, `GET /api/v1/setup-checklist` `require_station_approver` or `pilot_mode` detection, and `VITE_TARGET=web` exclusion of `StationSetupWizard`/`PrinterSetupHelper`/`encodeQrMatrix`.
   - Every single probe must record the exact mutated line, catching test/command name, and final outcome (**`KILLED`**, **`SURVIVED`**, or **`INVALID`**).

### Extra Scope Added in v9 (`F1`–`F9`), v10 (`V1`–`V5`), and v11 (Screen-First UI, Station Custody & Launchers)

Scrutinize all changes since `1951c90`:
1. **`F1`–`F9` Security & Integrity Fixes:**
   - `F1`: `backend/app/services/accounts_inventory.py` shared module (confirm zero `scripts` imports under `backend/`, and `/api/v1/institute-admin/accounts-report` succeeds inside `deploy/Dockerfile`).
   - `F2`: Runtime directory creation (`database.py`, audit, station state) and plain `docker run --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges` boot without compose overrides.
   - `F3`: PostgreSQL `verify_cloud_audit_logs()` full sequence-range / paginated chain verification (>1,000 rows), authoritative DB routing on `/audit-logs/verify`, and string return assertion on `get_last_entry_hash()`.
   - `F4`: `supabase_schema.sql` D6 parity (`last_login`, `must_change_password`, `is_pilot`), `docs/ARCHITECTURE.md` store authority definition, unified password policy across create/reset/change, and server-side `must_change_password` `403` gating.
   - `F5`: `deploy/nginx.conf` strict `auth_zone` coverage across all credential/challenge/enroll/approve/reset routes (`429`), IPv4/IPv6 CIDR matching in `TRUSTED_PROXY_IPS` (fail-closed when unset), and absence of `worker` sleep stub in `deploy/docker-compose.yml`.
   - `F6`: Compile-time removal of `PrintOperatorPortal-*.js` and operator API strings from `VITE_TARGET=web` `dist/`, verified present in `VITE_TARGET=desktop`, plus server-side `X-Station-Assertion` enforcement.
   - `F7`–`F9`: Parameterized route F-01 traversal test coverage, `scripts/report_metrics.py --check` CI enforcement, and live Postgres test run with zero Postgres skips.
2. **Pilot Tooling (`V1`–`V5`) & `tests/offline_guard.py`:**
   - `scripts/generate_pilot_env.py`: refuses overwrite, refuses `.env`, writes no account passwords to disk/stdout.
   - `scripts/pilot_cleanup.py` + `DELETE /api/v1/institute-admin/users/{username}`: typed confirmation (`CLEANUP PILOT`), refuses protected `.env`/`keys/`/`vault.db`, refuses non-pilot DB without `--allow-non-pilot-db`, restricts DELETE API strictly to `PILOT-*` accounts.
   - `scripts/pilot_residue_scan.py`: strictly read-only canary sweep reporting paths and match counts only without leaking raw file content.
   - `scripts/pilot_preflight.py` & `scripts/make_pilot_papers.py`: host/hardware readiness reporting and dummy canary papers.
   - `backend/app/core/database.py` (`V5`): Postgres pool timeouts (`connect_timeout`, `PG_POOL_TIMEOUT`, `PG_READINESS_TIMEOUT`, `PG_RECONNECT_TIMEOUT`) and TCP keepalives ensuring `/api/v1/health/ready` returns `503` within configured seconds on a partitioned DB.
   - `tests/offline_guard.py`: verify outbound network blocking stays intact across offline unit runs without breaking local socket/ASGI tests.

3. **v11 UI/UX, Desktop Station Custody & Password-Free Launcher (`P2.1`–`P2.9`):**
   - **Station Enrollment & Lifecycle (`StationsTab` / `stations.py`):** COE web enrollment (`POST /api/v1/stations/enroll`) still enforces `COE` role, distinct second approver, full 64-hex typed SHA-256 fingerprint, password re-entry on `/approve`, `/reject` (min 5-char reason + role + password), and `/revoke` (role + password + audit), plus `24h` pending expiry (`410`). Confirm `deploy/nginx.conf` includes `/reject` and `/revoke` in `auth_zone`.
   - **Desktop-Only Station Key Custody (`station_agent/station_session.py`, `StationSetupWizard.jsx`):** Confirm `/api/v1/operator/station/{local-info,setup,unlock,lock,sign-assertion}` reject non-loopback sockets (`403`), proxied `X-Forwarded-For` (`403`), non-operators (`403`), and `X-Client-Target=web` (`403`); private keys stay outside repo and NEVER appear in API responses, browser storage, React state, or logs; unlocked keys scrub to `0x00` on `/lock`, logout, or `STATION_UNLOCK_IDLE_SECONDS` expiry.
   - **Web-Build Exclusion:** Confirm `VITE_TARGET=web` build contains **zero** `PrintOperatorPortal`, `StationSetupWizard`, `PrinterSetupHelper`, `encodeQrMatrix`, or `/operator/station/` calls.
   - **Setup Checklist & Launchers:** Confirm `GET /api/v1/setup-checklist` enforces `require_station_approver` (`COE`/`INSTITUTE_ADMIN`) and exposes zero secrets/plaintext; confirm `Start-Pilot.cmd` / `scripts/pilot_launcher.py` bootstraps only `pilot-ia`, never writes `INSTITUTE_ADMIN_PASSWORD` to `.env.pilot` or any file, and clears container bootstrap env after readiness.

4. **Frontend, Dependency & E2E Check:**
   - Run `python -m unittest discover -s tests` (verify `tests/e2e/test_t4_full_role_workflows.py` executes end-to-end offline with zero PDFs created in `out/` or temp).
   - Run `npx oxlint src`, `VITE_API_URL=https://api.example.test VITE_TARGET=web npm run build`, and `VITE_TARGET=desktop npm run build` inside `frontend/`; grep `frontend/dist/` for `localhost:8000`, `supabase.co`, `service_role`, or `1234`.
   - Verify `requirements.txt`, `requirements.lock.txt`, and `frontend/package-lock.json` integrity hashes.

---

## 2. Output

Produce a concise sign-off addendum or updated `docs/VERIFICATION_REPORT.md`:
1. Verification result per item (PASS / FAIL + exact command output).
2. Full table of all >= 26 mutation probes (including >= 8 on the `F1`–`F9` / `V1`–`V5` / `offline_guard` scope and >= 6 on the `v11` routes, station custody, and launcher checks), showing Probe ID, Mutated Line, Catching Test, and Final Outcome (`KILLED` / `SURVIVED` / `INVALID`).
3. Any claims in `docs/AUDIT_REPORT.md`, `docs/ARCHITECTURE.md`, `docs/PILOT_HANDS_ON_GUIDE.md`, `docs/PILOT_RUNBOOK.md`, or `docs/PILOT_READINESS.md` found inaccurate or overstated.
4. Updated Go / No-Go verdict (remember online blockers in `docs/HUMAN_TODO.md` stay open until human execution; **never declare the system "secure"**).
