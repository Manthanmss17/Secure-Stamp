# Hosting, Persistent PostgreSQL, TLS Proxy & Backups (`docs/HOSTING_AND_BACKUPS.md`)

---

## 1. Hosting Architecture & Persistent Storage

- **Pilot Deployment:** Local Docker Compose stack (`deploy/docker-compose.yml` + `deploy/nginx.conf`) on the developer/pilot workstation with `1` dedicated test print station PC.
- **Production Hosting Target:** **`[OWNER DECISION NEEDED]`** (Managed PostgreSQL in an India region + TLS container host, **or** on-premise college LAN server backed by UPS and BitLocker/LUKS encrypted disks).
- **Render / Ephemeral Disk Warning (`render.yaml`):** Free/standard PaaS container disks (including Render web services without persistent disks + managed Postgres) are **ephemeral**: every redeploy or container restart **wipes local `vault.db`, local `local_audit_log.jsonl`, and local filesystem artifacts**. Production **must** run against persistent **PostgreSQL 16** (`DATABASE_URL=postgresql://...`) with automated off-host encrypted backups — never rely on ephemeral container disk.

---

## 2. Where Production Secrets Live

- **Cloud API / Worker (`deploy/docker-compose.yml`):** Inject `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`, `DATABASE_URL`, `POSTGRES_PASSWORD`, and `SUPABASE_SERVICE_KEY` exclusively via host secret manager / container runtime environment — never bake into Docker images and never mount `.env` into containers in production.
- **Windows Print Stations (`station_agent/secret_loader.py`):** Store required secrets in **Windows Credential Manager / DPAPI** (via `station_agent.secret_loader`) or system service environment variables. **`station_agent` blocks readiness in production mode if plaintext `.env` secret files are present on a print station.**
- **Print Station Hardware Standard:**
  - **Pilot:** `1` test PC.
  - **Production:** Dedicated exam-cell Windows PCs only, **BitLocker enabled**, no email or web browsing, **USB mass-storage ports blocked via Group Policy/BIOS**, separate privileged OS admin account distinct from daily operator account, and **NTP / `w32tm` clock sync** enabled (readiness blocks print when clock skew > `120 s`).

---

## 3. Reverse Proxy & TLS 1.2+ Configuration

Verified in [`deploy/nginx.conf`](../deploy/nginx.conf), [`deploy/Caddyfile`](../deploy/Caddyfile), and [`docs/POSTGRES_VERIFICATION.md`](POSTGRES_VERIFICATION.md):

- Edge proxy terminates **TLS 1.2 / TLS 1.3** (`HTTP 80 -> 301 HTTPS 443`) and enforces `Strict-Transport-Security`, `Content-Security-Policy` (`frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `26 MiB` upload cap (`413`), and auth/API rate limits (`429` via `limit_req_status 429`).
- Upstream headers use `proxy_hide_header` before `add_header` so security headers are never duplicated.
- Launch `uvicorn` behind the proxy with `--proxy-headers --forwarded-allow-ips=<PROXY_INTERNAL_IP>` and set `TRUSTED_PROXY_IPS=<PROXY_INTERNAL_IP>` (unset fails closed — untrusted spoofed `X-Forwarded-For` / `X-Forwarded-Proto` headers are ignored).

---

## 4. Audit Log Retention & Access Control

- **Retention Policy:** **`[OWNER DECISION NEEDED]`** (to be set per university examination records policy; configurable via `AUDIT_RETENTION_DAYS`).
- **Authorized Readers / Exporters:** Read and export (`GET /api/v1/audit-logs/export`, `GET /api/v1/institute-admin/audit-logs/export`, `audit_log.export_audit_logs()`) are strictly restricted to **`COE` and `INSTITUTE_ADMIN`**. Exported logs carry user/operator/IP identifiers (`AUDIT_PII_FIELD_INVENTORY`) and automatically strip/redact any secret- or question-like keys (`sanitize_audit_export_value()`).
- **Tamper Detection:** Multi-worker APIs write atomically under PostgreSQL `pg_advisory_xact_lock(73910421)` into `audit_logs` + signed `AUDIT_CHAIN_HEAD` in `system_controls`, verifiable via `GET /api/v1/institute-admin/audit-logs/verify`.

---

## 5. Encrypted Backup & Verified Restore Drill (Exact D4 Commands)

Backup cadence & off-site storage location: **`[OWNER DECISION NEEDED]`** (recommended: nightly automated encrypted snapshot + pre-exam and post-exam snapshots stored off-host).

- **Client Version Rule (Verified in D4):** Run `pg_dump` / `pg_restore` from a **PostgreSQL 16** client matching the `postgres:16-alpine` server (a PostgreSQL 17 client emits `SET transaction_timeout = 0;` which Postgres 16 rejects on restore).
- **Create Encrypted Backup (PBKDF2-HMAC-SHA256 600,000 iter + AES-256-GCM):**
  ```bash
  # Passphrase supplied via env var (min 16 bytes; never pass secrets on CLI args)
  python scripts/backup_vault.py \
    --pg-dsn "$DATABASE_URL" \
    --out /backups/securestamp_$(date +%F).ssbak \
    --passphrase-env BACKUP_PASSPHRASE
  ```
- **Scratch Restore & Parity Check (Compares all 28 table row counts + `audit_logs` + `AUDIT_CHAIN_HEAD` HMAC):**
  ```bash
  # Restore into an isolated scratch DB (never overwrite live DB during drills)
  python scripts/restore_vault_check.py \
    --backup /backups/securestamp_YYYY-MM-DD.ssbak \
    --pg-restore-dsn "$SCRATCH_POSTGRES_DSN" \
    --passphrase-env BACKUP_PASSPHRASE
  ```
  Drill passes only when `restore_vault_check.py` exits `0` with `"ok": true` and exact `table_counts` + `audit_head` match.

---

## 6. Exam-Start Concurrent Login Sizing & PostgreSQL Timeout Hardening

- **Measured Argon2id Concurrency Baseline (F9 Load Run, 2 vCPUs):**
  - Hashing uses OWASP-aligned **Argon2id** (`m = 65536 KiB` = `64 MiB`, `t = 3` iterations, `p = 1` thread per verification — stored in `backend/app/repositories/users_db.py`). **Never weaken `m` or `t` to chase latency.**
  - Under `10` simultaneous logins on the `2`-vCPU Compose container, observed **`p95 = 3147.58 ms` (~3.1 s)** with `0` errors (steady-state authenticated API traffic ran at `p95 = 1061.63 ms` across 40 concurrent threads).
- **Production Sizing Guidance (Without Weakening Password Hashing):**
  - **Memory headroom:** Each active Argon2id verification allocates `64 MiB` transient RAM. Size container memory >= `(expected_concurrent_logins * 64 MiB) + (workers * 192 MiB) + 512 MiB` safety margin (e.g., `1.5 GiB` minimum for 10 simultaneous logins; `2–4 GiB` for 20–40 simultaneous logins).
  - **CPU & Uvicorn worker count:** Because `p = 1`, throughput scales linearly with dedicated vCPUs up to Postgres pool limits. Use `uvicorn --workers = min(vCPUs, 4)` (or scale replicas horizontally behind Nginx/cloud LB) when serving `>= 25` exam operators arriving simultaneously.
  - **Nginx Rate Limit Coordination (`deploy/nginx.conf`):** `auth_zone` enforces `10r/m` (`burst=5`) **per source IP**. If all campus stations sit behind one NAT IP during exam morning roll-call, stagger logins cleanly or ensure stations present distinct Campus VLAN IPs to Nginx (`TRUSTED_PROXY_IPS` configured via CIDR).
- **PostgreSQL Partition Fail-Closed Timeouts (`backend/app/core/database.py`):**
  - Default `psycopg_pool` waits (`30s` pool timeout + `300s` reconnect) previously caused `/api/v1/health/ready` to hang `40–60 s` on a network partition.
  - Hardened defaults: `PG_CONNECT_TIMEOUT=3`, `PG_POOL_TIMEOUT=3.0`, `PG_READINESS_TIMEOUT=3.0`, `PG_RECONNECT_TIMEOUT=10.0`, `PG_KEEPALIVES=1`, `PG_KEEPALIVES_IDLE=5`, `PG_KEEPALIVES_INTERVAL=2`, `PG_KEEPALIVES_COUNT=2`, and `PG_STATEMENT_TIMEOUT_MS=5000`, forcing `/api/v1/health/ready` to fail closed (`503`) within ~`1.5–4 s` when Postgres becomes unreachable.
