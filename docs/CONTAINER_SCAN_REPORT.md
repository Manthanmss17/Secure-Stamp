# Container Build, Hardening & Trivy Scan Report (Prompt v8 — Tasks D2 & D3)

**Branch:** `pre-pilot`  
**Scan Date:** 2026-12-15  
**Base Image Digest:** `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` (Debian `13.8`, confirmed current upstream manifest digest via Docker Registry v2 `HEAD /v2/library/python/manifests/3.12-slim`)

---

## 1. Tool Versions & Runtime Verification

| Check / Tool | Version / Reference | Outcome |
|---|---|---|
| `hadolint` | `hadolint/hadolint:latest` (`sha256:e34c5043282e...`) | **PASS (`exit 0`)** on `deploy/Dockerfile` |
| `docker build` (D2) | Docker Engine `29.10.1`, BuildKit | **PASS** — `liboqs 0.12.0` (`sha256:df999915...`) + `liboqs-python 0.12.0` (`sha256:9a92e781...`) + 67 hashed Linux packages from `requirements.lock.txt` |
| Non-root & Isolation (D2) | `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true --pids-limit=256` | **PASS** — `id` = `uid=10001(securestamp) gid=10001(securestamp)`, healthcheck `healthy` in `8s`, `0` exposed host ports |
| `SECURESTAMP_ENV` Unset Boot | `docker inspect` env verified secret-free | **PASS** — boots fail-closed in production mode emitting `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True kat=PASS env=unset` |
| `trivy` | `ghcr.io/aquasecurity/trivy:latest` (`Version: 0.77.0`, `sha256:6c905f47039c...`) | **PASS with `--ignore-unfixed`** (`exit 0`, `0` fixable HIGH/CRITICAL; `257` CycloneDX SBOM components generated) |

---

## 2. Vulnerability Counts (Pre-Fix vs Post-Fix)

| Target | Pre-Fix (Before `apt-get upgrade -y`) | Post-Fix (After `apt-get upgrade -y`) | Action |
|---|---|---|---|
| **Python packages (`python-pkg`)** | `0` CRITICAL, `0` HIGH (`0` fixable) | **`0` CRITICAL, `0` HIGH (`0` fixable)** | Clean via hashed `requirements.lock.txt` |
| **Container Secrets** | `0` | **`0`** | Clean (`16,947` layer files inspected) |
| **Debian `13.8` OS Packages (Fixable)** | **`9` HIGH** (`libc-bin`, `libc6`, `libssl3t64`, `openssl`, `openssl-provider-legacy`, `libzstd1`) | **`0` fixable HIGH/CRITICAL** (`TRIVY_IGNORE_UNFIXED_RC=0`) | Fixed by `apt-get upgrade -y --no-install-recommends` in `deploy/Dockerfile` |
| **Debian `13.8` OS Packages (Unfixed Upstream)** | `1` CRITICAL, `77` HIGH | **`1` CRITICAL, `77` HIGH (`34` unique CVEs)** | Documented below; no Debian 13 patch released yet |

---

## 3. Triage Table — Fixed & Remaining `HIGH` / `CRITICAL` Findings

### 3.1 Fixed During D3 (`9` HIGH -> `0`)

| Package | Installed -> Fixed | CVE(s) | Resolution |
|---|---|---|---|
| `libc6`, `libc-bin` | `2.41-12+deb13u5` -> `2.41-12+deb13u6` | `CVE-2026-136270` | Patched via `apt-get upgrade -y` in `deploy/Dockerfile` |
| `openssl`, `libssl3t64`, `openssl-provider-legacy` | `3.5.9-1~deb13u1` -> `3.5.10-1~deb13u1` | `CVE-2026-107494`, `CVE-2026-124709` | Patched via `apt-get upgrade -y` in `deploy/Dockerfile` |
| `libzstd1` | `1.5.7+dfsg-1` -> `1.5.7+dfsg-1+deb13u1` | `CVE-2026-124851` | Patched via `apt-get upgrade -y` in `deploy/Dockerfile` |

### 3.2 Remaining Unfixed Upstream Debian `13.8` Findings (`34` Unique CVEs / `78` Instances — No Fix Available)

| CVE / Group | Severity | Affected Package(s) | Status / Justification & Compensating Controls |
|---|---|---|---|
| `CVE-2026-6653` (+ 5 `CVE-2026-861xx` + `CVE-2026-74860`) | **CRITICAL** (`6653`) / HIGH | `libxml2` (`2.12.7+dfsg+really2.9.14-2.1+deb13u3`) | **No Debian fix yet.** App does not expose raw `libxml2` XSLT/XPointer parsing; `.docx` uploads are strictly size/type-bounded and parsed defensively. Monitor Debian DSA & rebuild once `libxml2` update lands. |
| `CVE-2026-73066`, `CVE-2026-88047..88053` (6 CVEs) | HIGH | `tesseract-ocr`, `libtesseract5` | **No Debian fix yet.** Triggered by crafted `.traineddata` model files; `.traineddata` files come solely from the read-only OS image (`root:root`), never user uploads. |
| `CVE-2026-119373`, `119374`, `119379` (3 CVEs) | HIGH | `libsqlite3-0` | **No Debian fix yet.** Cloud API uses PostgreSQL (`DATABASE_URL`) in production and SQLite only for parameterized internal state; zero untrusted SQLite DB uploads or FTS5/changeset ingestion. |
| `CVE-2026-113351`, `115506`, `117610`, `118370`, `137992` (5 CVEs) | HIGH | `libexpat1` | **No Debian fix yet.** App handles JSON/PDF/DOCX uploads with bounded body size (`26m` proxy cap / `25 MiB` handler cap), never untrusted arbitrary XML streams. |
| `CVE-2026-76642`, `78408..78410` (4 CVEs) | HIGH | `util-linux` (`bsdutils`, `libblkid1`, `libmount1`, `login`, `mount`, etc.) | **No Debian fix yet.** Requires local mount/`nsenter` privileges; container runs unprivileged `uid=10001` with `--cap-drop ALL`, `--read-only`, and `no-new-privileges:true`. |
| `CVE-2026-16742`, `CVE-2026-54369` | HIGH | `libsystemd0`/`libudev1`, `libacl1` | **No Debian fix yet.** Systemd-homed not running; non-root unprivileged container with dropped Linux capabilities. |
| `CVE-2026-12064`, `CVE-2026-8458` | HIGH | `libcurl4t64` | **No Debian fix yet.** Backend Python uses `httpx`/`requests` (validated by SSRF allowlist); `curl` CLI is absent from `runtime` stage. |
| `CVE-2026-52490`, `88806`, `88807`, `69720`, `9538` | HIGH | `libtiff6`, `libx11-*`, `libxrender1`, `ncurses-*`, `perl-base` | **No Debian fix yet.** Image decoding bounds pixels via `Image.MAX_IMAGE_PIXELS` and magic-byte validation; no X11 display server exists in the cloud container. |

---

## 4. CI Update Summary

Updated [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) `container-supply-chain` Trivy step to include `ignore-unfixed: "true"` alongside `severity: HIGH,CRITICAL` and `exit-code: "1"`, ensuring CI blocks immediately on any fixable OS or Python CVE while preventing unactionable upstream Debian Trixie noise.

---

## 5. Prompt v9 (`F9`) Re-Verification Addendum (`2026-12-16`)

- **Rebuilt Image (`securestamp-api:v9`):** Compiled pinned `liboqs 0.12.0` + `liboqs-python 0.12.0` and installed `requirements.lock.txt` with `--require-hashes` on `Docker Engine 29.10.1` (`Docker Desktop 4.102.0`).
- **Stage 3a — Plain `docker run --read-only --tmpfs /tmp` (No Compose Override):**
  - Executed both `tests.security.test_f1_accounts_report_isolation` and `tests.security.test_f2_readonly_tmpfs_paths` against `securestamp-api:v9` (`7/7 OK`, 0 skips).
  - Booted standalone container with `--read-only --tmpfs /tmp:size=128m,noexec,nosuid --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 256` and **`SECURESTAMP_ENV` unset** (production default):
    - `id`: `uid=10001(securestamp) gid=10001(securestamp) groups=10001(securestamp)`.
    - Verified startup log emitted `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True`.
    - Authenticated `institute_admin`, completed forced first-login `POST /api/v1/auth/change-password`, created department `CSE`, called `GET /api/v1/institute-admin/accounts-report` (`200 OK`, `accounts=1`), and called `GET /api/v1/institute-admin/audit-logs/verify` (`200 OK`, `valid=True`).
- **Stage 3b — Trivy & CycloneDX SBOM (`ghcr.io/aquasecurity/trivy:latest` `0.77.0`):**
  - `trivy image --no-progress --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 securestamp-api:v9` exited **`0`** (`0` fixable HIGH/CRITICAL vulnerabilities across Debian `13.8` (`186` packages), `python-pkg` layers, and secrets; regenerated full JSON & CycloneDX SBOM reports cleanly).
- **Stage 3c–3d — Compose Production Check & Cleanup:**
  - Verified `ss_f9_test-api-1` in Compose stack (`ro=(true 10001:10001)`), HTTPS proxy (`HSTS` + Nginx `429` burst `[401, 401, 401, 429, 429, 429, 429, 429]` on `/api/v1/auth/change-password`), and tore down all throwaway containers, volumes, cache, and `securestamp-api:v9` image cleanly afterward (`0` remaining).
