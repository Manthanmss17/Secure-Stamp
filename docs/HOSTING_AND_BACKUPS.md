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
