# PostgreSQL & Compose Stack Verification Report (D4)

- **Date:** 2026-12-15
- **Branch:** `pre-pilot`
- **Container Stack:** `deploy/docker-compose.yml` + `deploy/nginx.conf` + `securestamp-api:v8` (`uvicorn --workers 3`, `liboqs 0.12.0` + `liboqs-python 0.12.0`, `psycopg==3.3.9`, `psycopg-pool==3.3.3`) + `postgres:16-alpine` (`sha256:38fc304aa...`) + `redis:7-alpine` (`sha256:7f7d30b7f...`) + `nginx:1.27-alpine` (`sha256:65645c7bb...`).
- **Isolation:** Ran exclusively offline (`SUPABASE_URL=""`, `SUPABASE_SERVICE_KEY=""`) against a throwaway `-p ss_d4_test` project with throwaway self-signed TLS certs and random keys, torn down (`down -v`) after verification.

---

## 1. Compatibility & Schema Gaps Discovered and Fixed

Running live multi-worker Compose and PostgreSQL 16 surfaced five concrete defects that static review and SQLite-only `TestClient` tests missed:

| Area | Issue Discovered | Fix Applied |
|---|---|---|
| `deploy/docker-compose.yml` (`redis`) | `redis:7-alpine` exited `127` (`setpriv: setresuid failed`) under `cap_drop: ALL` + `read_only: true` | Configured `user: "999:999"` + writable `/data` tmpfs (`noexec,nosuid`). |
| `deploy/docker-compose.yml` & `deploy/nginx.conf` (`proxy`) | Port mapping `80:8080` mismatched Nginx; `nginx` master worker dropped caps failed `chown(/var/cache/nginx/client_temp)`; duplicate security headers (`nosniff, nosniff`, `DENY, DENY`); `limit_req` returned default `503` instead of `429` | Exposed `80:80` + `443:443`; added `CHOWN/SETGID/SETUID` alongside `NET_BIND_SERVICE`; added `proxy_hide_header` before `add_header`; set `limit_req_status 429;`. |
| `backend/app/core/database.py` & repositories | `psycopg3` rejects unescaped `%` in parameterized SQL literals; `GROUP BY` in `ingestion.py:1908,1951` omitted non-aggregated columns; `jobs_blueprints_db.py:267` used two-arg SQLite scalar `MAX(?, ...)`; `exists(VAULT_DB_PATH)` checks skipped Postgres when local `.db` absent | Added `translate_sqlite_sql_for_postgres()`, `CompatRow`, `DB_INTEGRITY_ERRORS`, `DB_OPERATIONAL_ERRORS`, `database_exists_or_postgres()`, strict `MAX(...)` aggregates in `ingestion.py`, pre-query copy count in `jobs_blueprints_db.py`, and shared Postgres `audit_logs` + `AUDIT_CHAIN_HEAD` under `pg_advisory_xact_lock(73910421)`. |
| Pool Exhaustion / Nested Advisory Lock (`schema.py`, `jobs_blueprints_db.py`) | Calling `postgres_advisory_lock()` on a second pool connection on every DB helper caused 12 racing threads to exhaust `PG_POOL_MAX_SIZE=20`, aggravated by `_db_get_print_job` holding its connection across `_deserialize_print_job` -> `_attach_job_blueprint_fallback` | Cached initialized Postgres DSNs in-process; acquired `pg_advisory_xact_lock(73910411)` on the single DDL connection; closed `_db_get_print_job` connection before `_deserialize_print_job`. |
| `scripts/backup_vault.py` & `scripts/restore_vault_check.py` | Postgres mode did not capture/verify table counts or `AUDIT_CHAIN_HEAD`, and Debian Trixie `pg_dump` v17 emitted `SET transaction_timeout = 0;` rejected by Postgres 16 `pg_restore` | Added `_postgres_table_counts_and_audit()` parity checks across all tables + `AUDIT_CHAIN_HEAD`; verified restore using matching PostgreSQL 16 `pg_dump`/`pg_restore`. |

---

## 2. Proxy & Network Controls Over HTTPS (Observed Output)

- **Port isolation:** Direct host connections to `127.0.0.1:5432` (Postgres), `127.0.0.1:6379` (Redis), and `127.0.0.1:8000` (API) were refused (`[PASS]`). Only `proxy` bound loopback ports.
- **HTTP -> HTTPS redirect:** `GET http://127.0.0.1:18080/api/v1/health/live` -> `301` to `https://127.0.0.1/api/v1/health/live`.
- **TLS:** Negotiated `TLSv1.3` (`TLS_AES_256_GCM_SHA384`).
- **Headers (`GET https://127.0.0.1:18443/api/v1/health/ready`):** Single-valued `strict-transport-security: max-age=31536000; includeSubDomains`, `content-security-policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'`, `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`.
- **Cookies & CSRF:** HTTPS login issued `HttpOnly`, `Secure`, `SameSite=strict` session cookies; cookie `POST` without `X-CSRF-Token` returned `403`.
- **Error redaction:** Malformed JSON `POST /api/v1/auth/login` returned `422` with zero stack trace.
- **Spoofed `X-Forwarded-For`:** 6 failed logins with rotating `198.51.100.*` headers triggered persistent lockout `[401, 401, 401, 401, 401, 429]`.
- **Upload cap & rate limit:** 27 MiB payload rejected with Nginx `413`; login burst rejected with Nginx `429`.

---

## 3. PostgreSQL Integration & Concurrency Tests (`11/11` Passing)

Executed inside `ss_d4_test_internal` against live `postgres:16-alpine` (`python -m unittest -v tests/integration/test_postgres_compatibility.py`):

- **Result:** `Ran 11 tests in 1.592s — OK`
  - `test_schema_init_is_idempotent`: `ok`
  - `test_parallel_job_lock_single_winner_on_postgres`: 20 racing threads -> **1 winner**, 19 `409` rejections (`ok`)
  - `test_server_time_nonce_replay_blocked_on_postgres`: replay rejected (`ok`)
  - `test_concurrent_audit_append_no_chain_fork_on_postgres`: 20 concurrent appends across 10 workers -> monotonic `seq` 1..20, zero chain forks, `verify_cloud_audit_logs()` valid (`ok`)
  - `test_two_person_station_enrollment_on_postgres`: proposer self-approval `403`, distinct approver activation `ACTIVE`, revocation `REVOKED` (`ok`)
  - `TestPostgresSqlTranslation` (6 translation & `CompatRow` tests): `ok`

---

## 4. Five-Minute Multi-Worker HTTP Load Test & Latency Budget

Executed `run_http_load.py` over TCP HTTP against the 3-worker `uvicorn` container (`http://api:8000`, `liboqs` active, `Postgres 16` + `Redis 7` backing store):

- **Load profile (`301.06s`):** `100` concurrent Teacher workers + `20` Print Operator workers (1/3 executing live `POST /operator/station-challenge` + Ed25519 signing + `GET /operator/jobs`) + `2` COE/Institute Admin workers.
- **Throughput & Reliability:** `30,178` HTTP requests (`100.24 req/s`), `status_counts: {"200": 30178}`, `error_rate: 0.0%`, `DB_LOCKED_OR_TRACEBACK_COUNT=0`.
- **Observed Latency (`ms`):**
  - Overall: `mean = 677.03 ms`, **`p50 = 467.02 ms`**, **`p95 = 1941.22 ms`**, **`p99 = 3365.78 ms`**, `max = 8599.96 ms`.
  - By Role `p95`: Teacher `1862.80 ms`, Operator `2416.24 ms` (includes 2 sequential round-trips per challenge-signed `/jobs` iteration), COE/Admin `1791.14 ms`.
  - Argon2id Login (`64 MiB`, `t=3`): Serial `p50 = 220.30 ms`, `p95 = 256.41 ms`; 10 concurrent logins across 3 workers (2.0 vCPU cap): `p50 = 3745.38 ms`, `p95 = 4328.57 ms`.
- **Resource Telemetry (`docker stats` steady state):** `api` `62.08%–78.67%` CPU / `317.8 MiB` RAM; `postgres` `30.16%–38.48%` CPU / `143.7 MiB` RAM; `redis` `0.45%–0.56%` CPU / `11.6 MiB` RAM.
- **Diagnosis of prior `2.7 s` `TestClient` artifact vs real server:** The earlier `2.6 s`–`3.9 s` `TestClient` p95 came from firing `100` Python threads into a single-process ASGI `TestClient` portal under the CPython GIL + single SQLite file. Moving to multi-worker `uvicorn` + Postgres cut 120-user sustained `100 RPS` p95 below `2.0 s` (`1941 ms`) despite running full per-request DB `token_version`/`jti` revocation checks; remaining tail latency (`p99 = 3.37 s`) is due to sync FastAPI endpoint threads (`def` endpoints using synchronous `psycopg_pool` inside 3 worker processes capped at 2.0 vCPUs).
- **Proposed Pilot/Production Latency Budget:**
  - Authenticated reads/metadata (`p95`): **<= 2,000 ms** -> **MET (`1941.22 ms`)**
  - Server error / DB lock rate: **< 0.1% / 0 locks** -> **MET (`0.0%` / `0` locks)**
  - Interactive single login (`p95`, Argon2id 64 MiB): **<= 500 ms** -> **MET (`256.41 ms`)** (for >10 concurrent logins/sec at exam start, provision >=4 API vCPUs / horizontal replicas).

---

## 5. Chaos & Canary Plaintext Verification

1. **Canary Seeding:** Encrypted `CANARY_D4_PLAINTEXT_9F42C8E1` (`qid=9991`) into Postgres via `ML-KEM-768` recipient envelope and scanned all `28` Postgres tables -> `0` plaintext matches.
2. **`SIGKILL` API Mid-Operation:** Killed `ss_d4_test-api-1`; probe observed `ReadTimeout`, restarted cleanly to `/api/v1/health/ready == 200`, pre-locked `JOB-CHAOS-4D018EE4` stayed locked (`409 Conflict`), and `verify_cloud_audit_logs()` passed.
3. **Postgres Restart & Network Partition:** `docker restart ss_d4_test-postgres-1` recovered cleanly (`200`). `docker network disconnect` on `postgres` failed-closed `/api/v1/health/ready` (`503`), and `docker network connect` recovered automatically (`200`).
4. **Canary Filesystem & Log Sweep:** `grep -rn` on `api:/tmp`, `postgres:/var/lib/postgresql/data`, and `docker logs` of all 5 containers -> `0` matches.

---

## 6. Encrypted `pg_dump` / `pg_restore` Verification

- Executed `scripts/backup_vault.py --pg-dsn ...` and `scripts/restore_vault_check.py --pg-restore-dsn ...` into scratch DB `securestamp_restore_test` using matching PostgreSQL 16 `pg_dump`/`pg_restore`:
  - Matched exact counts across all **`28`** tables (including `audit_logs: 130`, `department_subjects: 50`, `departments: 5`, `institute_users: 5`, `print_jobs: 4`, `print_stations: 2`, `questions: 1`, `system_controls: 2`).
  - Verified restored `AUDIT_CHAIN_HEAD` HMAC (`3ac0268d6cd7fd3f4ce28f11787618cd844c373f2d4d2e804ce06324749fbe33`, `last_seq: 130`) matched pre-backup chain head verbatim.
  - **Operational note:** Backup/restore tooling host `pg_dump`/`pg_restore` must match the PostgreSQL server major version (`16`); `pg_dump` v17 injects `SET transaction_timeout = 0;` which Postgres 16 rejects.

---

## 7. Prompt v9 (`F9`) Live Re-Verification Addendum (`2026-12-16`)

Re-verified on `pre-pilot` after F1–F8 fixes against live `postgres:16-alpine`, `redis:7-alpine`, `nginx:1.27-alpine`, and 3-worker `securestamp-api:v9`:

### 7.1 Live PostgreSQL 16 Full Test Suite (`0` Postgres Skips)

- **Focused Postgres + F3 Suite (`17/17 OK` in `19.252s`):** `tests.integration.test_postgres_compatibility` (11 tests incl. all 5 live-Postgres concurrency tests) and `tests.integration.test_f3_postgres_audit_chain` (6 tests incl. `1,505`-row Postgres chain verification, `str` head hash check, delete/truncate/reorder/edit tamper detection, 2-process concurrent append without chain fork, and empty local file `/audit-logs/verify`) all passed.
- **Full Repository Suite (`DATABASE_URL` Set):** `python -m unittest discover -s tests` ran **`146`** tests (`174.981s`, **`OK (skipped=3)`**): **0 Postgres skips** (`all 9 live PostgreSQL tests executed and passed`); the 3 skips are exclusively env-gated host Docker/Nginx opt-ins (`SECURESTAMP_CONTAINER_IMAGE`, `SECURESTAMP_TEST_NGINX`), each verified separately in Stages 3a and F5.

### 7.2 Three-Minute Multi-Worker HTTP Load Comparison vs. Earlier `D4` Baseline

Executed directly against `http://api:8000` (3-worker `uvicorn`, `liboqs 0.12.0`, PostgreSQL 16 + Redis 7, `60` Teacher + `15` Print Operator w/ live `station-challenge` + Ed25519 assertion + `2` COE/Admin workers) for **`180.38 s`**:

| Metric | Earlier D4 (`5m` Load) | F9 Re-Check (`3m` Load) | Comparison |
|---|---:|---:|---|
| Requests / Throughput | `30,178` req (`100.24 RPS`) | `22,032` req (**`122.14 RPS`**) | **+21.8% RPS** |
| HTTP 200 / Error Rate | `30,178` (`0.0%` errors) | `22,032` (**`0.0%` errors**) | Unchanged (`0` 5xx/errors) |
| Latency `mean` | `677.03 ms` | **`627.03 ms`** | -7.4% |
| Latency `p50` | `467.02 ms` | **`573.98 ms`** | Within SLA (`<= 2000 ms` p95 budget) |
| Latency `p95` | `1941.22 ms` | **`1059.81 ms`** | **-45.4% faster `p95`** |
| Latency `p99` | `3365.78 ms` | **`1797.21 ms`** | **-46.6% faster `p99`** |
| Serial Argon2id Login | `p50=220.30 / p95=256.41 ms` | `p50=229.85 / p95=300.49 ms` | Comparable (`<= 500 ms` SLA) |
| 10-Thread Concurrent Login | `p50=3745.38 / p95=4328.57 ms` | `p50=2987.04 / p95=3147.58 ms` | **-27.3% faster `p95`** |

By role (`p95`): Teacher `808.19 ms`, Operator `1864.43 ms`, Admin `831.70 ms`.

### 7.3 Chaos & Canary Plaintext Verification

1. **D1(B) Canary Sweep (`CANARY_F9_PLAINTEXT_83B19D04`):** Encrypted `qid=99991` under `STA-F9-01` ML-KEM-768 recipient envelope and scanned all `21` Postgres `public.*` tables -> **`0` matches**; post-chaos sweep of all container logs, `api:/tmp`, and `postgres:/var/lib/postgresql/data` -> **`0` matches**.
2. **`SIGKILL` API Mid-Operation:** Locked `JOB-F9-CHAOS-01` (`PRINTING_IN_PROGRESS`) -> `docker kill -s SIGKILL ss_f9_test-api-1` (`State: exited|137|0` — note Docker `unless-stopped` does not auto-restart an explicit `docker kill` invocation; restarted with `docker start`, recovered to `/api/v1/health/ready == 200`, `JOB-F9-CHAOS-01` remained `PRINTING_IN_PROGRESS`, `/audit-logs/verify` returned `valid=True`).
3. **Postgres Restart & Network Partition:** `docker restart ss_f9_test-postgres-1` recovered cleanly (`/health/ready == 200`). `docker network disconnect ss_f9_test_internal ss_f9_test-postgres-1` failed-closed `/health/ready` with **`503`** (note: existing pooled TCP sockets wait up to ~40–60s TCP/pool timeout before raising `503`), and `docker network connect` recovered to **`200`**.
4. **Teardown:** Throwaway `ss_f9_test` stack, volumes (`down -v`), temporary certs/env, and test image removed completely. Note: Stage 3d re-ran load/chaos and relied on D4's existing `pg_dump`/`pg_restore` verification (no backup schema changes occurred in F1–F8).
