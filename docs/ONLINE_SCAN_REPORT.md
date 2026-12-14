# Online Security & Dependency Scan Report (Prompt v7 — Task S2)

**Branch:** `pre-pilot`  
**Scan Date:** 2026-12-14  
**Scope:** Full working repository + git history (`77` commits scanned by Gitleaks) using throwaway scanners installed outside the repository.

---

## 1. Historical Secrets Notice & Rotation Status
- **`gitleaks` found `6` historical findings in `tests` / retired root test scripts (`0` secrets in current `HEAD`), and `trufflehog --only-verified` found `0` verified secrets (`0` unverified secrets) across full git history.**
- All `6` historical Gitleaks hits are retired dummy test literals (`"test..."` 49-character fixtures and `BASELINE_SECRET_KEY_HASH` in commit `c496e9727a29`), **not** live production credentials.
- Regardless, per Section 1 / Step 2 of `docs/HUMAN_TODO.md`, **treat all pre-hardening secrets (`JOB_SIGNING_KEY`, dev/default passwords, Supabase keys) as exposed and rotate them before any push to a remote**. History rewriting (`git filter-repo`) remains a pending owner decision.

---

## 2. Scanner Inventory & Counts (Pre-Fix vs Post-Fix)

| Tool | Version | Exact Command | Pre-Fix Counts | Post-Fix Counts |
|---|---|---|---|---|
| `pip-audit` | `2.10.1` | `pip-audit -r requirements.lock.txt --format json` | `0` vulnerabilities | **`0` vulnerabilities** |
| `npm audit` | `npm CLI` | `npm audit --audit-level=moderate` (in `frontend/`) | `2` HIGH (`vite`, `source-map-js`) | **`0` vulnerabilities** (`vite@8.4.0`, `source-map-js@1.3.0`) |
| `bandit` | `1.9.4` | `bandit -r backend station_agent encryption_engine fingerprinting forensics <root *.py> -f json` | `1` HIGH, `12` MEDIUM, `544` LOW | **`0` HIGH, `9` MEDIUM (all FP), `544` LOW** |
| `semgrep` | `1.189.0` | `semgrep --config p/python --config p/javascript --exclude .venv --exclude node_modules --exclude dist --exclude tests --json .` | `1` ERROR, `4` WARNING | **`0` ERROR, `3` WARNING (all FP)** |
| `ruff` | `0.17.7` | `ruff check . --exclude .venv,frontend/node_modules,frontend/dist --output-format=json` | `5149` total (`5` `F821`, `90` `S110`, `7` `S112`, style/upgrade rules) | **`5153` total (`4` false-positive `F821 sk_buf`, `0` real `F821`, real `datetime` bug fixed)** |
| `gitleaks` | `v8.30.1` | `gitleaks detect --source . --no-banner -f json` | `6` historical (0 in `HEAD`) | **Same (`6` git history only, 0 in `HEAD`)** |
| `trufflehog` | `3.100.1` | `trufflehog git file://. --only-verified --json` | `0` verified, `0` unverified | **`0` verified, `0` unverified** |

> Note on `trivy`: `trivy` / `docker` binaries are not installed in this Windows host environment (handled under Task S4 static/container check and CI).

---

## 3. Triage Table — High / Critical / Error / Security Medium Findings

| Scanner / Rule | Severity | Location (`file:line`) | Disposition | Analysis & Action Taken |
|---|---|---|---|---|
| `npm audit` (`vite` `8.3.0-8.3.2`) | **HIGH** | `frontend/package.json:22`, `frontend/package-lock.json:1273` | **Real Issue (Fixed)** | 6 Vite advisories (`launch-editor` Windows escaping, `server.fs.allow`, `?vite-wasm-instance`). Updated `vite` to `8.4.0` (published `2026-11-26`, 18 days old >= 14d). |
| `npm audit` (`source-map-js` `1.0.0-1.2.1`) | **HIGH** | `frontend/package-lock.json:1246` | **Real Issue (Fixed)** | DoS via indexed source-map section offsets. Updated lockfile to `source-map-js@1.3.0` (published `2026-11-29`, 15 days old >= 14d). `npm audit --audit-level=moderate` now `0`. |
| `bandit` (`B324`) & `semgrep` (`insecure-hash-algorithm-md5`) | **HIGH / WARN** | `backend/app/api/v1/coe.py:543` | **Real Issue (Fixed)** | `paper_id` derived via `hashlib.md5(...)`. Replaced with `hashlib.sha256(...)` + AST regression test (`test_s2_scanner_remediations.py`). |
| `semgrep` (`dangerous-subprocess-use-tainted-env-args`) | **ERROR (High)** | `station_agent/paper_builder.py:2381` | **Real Issue (Fixed)** | `printer_name` passed into `SumatraPDF.exe -print-to <printer>` without flag/control-char check. Extracted `_validate_sumatra_printer_name()` rejecting leading `-`, control chars (`<32`, `127`), and >256-char strings + regression test. |
| `ruff` (`F821` undefined `datetime`) | **Bug / High** | `station_agent/printer_health.py:1386` | **Real Issue (Fixed)** | `from __future__ import annotations` deferred evaluation of `Optional[datetime.datetime]`, hiding missing `import datetime` (`typing.get_type_hints()` raised `NameError`). Added `import datetime` + regression test. |
| `bandit` (`B310` `urllib.request.urlopen`) | MEDIUM | `glm_ocr.py:97, 184, 208` | **Real Issue / Hardened (Fixed)** | Even after SSRF validation (`validate_glm_endpoint_url`), `urllib.request.urlopen` allows non-HTTP schemes in static analysis. Migrated to `httpx.get`/`httpx.post` + regression test. |
| `bandit` (`B615` `from_pretrained`) | MEDIUM | `glm_ocr.py:134, 140` | **False Positive** | `local_files_only=True` is explicitly enforced; no remote HuggingFace download occurs. |
| `bandit` (`B608` SQL construction) | MEDIUM | `ingestion.py:1948`, `backend/app/api/v1/coe.py:603`, `backend/app/repositories/users_db.py:995`, `backend/app/services/vault_selection.py:361, 641` | **False Positive** | All 5 f-strings interpolate fixed allowlisted column names / boolean SQL clauses (`WHERE status = 'ACTIVE'`), zero user-controlled input. |
| `bandit` (`B108` temp markers) | MEDIUM | `station_agent/printer_health.py:340, 341` | **False Positive** | Hardcoded `"/tmp/"`, `"/var/tmp/"` literals used to *block* binaries running out of world-writable directories. |
| `semgrep` (`python-logger-credential-disclosure`) | WARNING | `backend/app/api/v1/auth.py:327`, `backend/app/core/auth.py:552`, `station_agent/secret_loader.py:115` | **False Positive** | Triggers on log message keywords (`"token"`, `"Credential"`); logs only exception summary or config variable *name*, never secret values. |
| `ruff` (`F821` undefined `sk_buf`) | Error (Lint) | `station_agent/api.py:720, 945`, `station_agent/edge_main.py:106, 107` | **False Positive** | `sk_buf` is bound unconditionally before `try:`; outer `finally: del sk_buf` causes Ruff static heuristic false positive on inner `lambda`. |

---

## 4. Git History Findings (`gitleaks v8.30.1` — Secrets Redacted)

| Commit | File | Line | Rule / Type | First 4 Chars | Length | Disposition |
|---|---|---|---|---|---|---|
| `fbcb0e407742` | `test_institute_admin.py` | 23 | `generic-api-key` | `test` | 49 | Historical dummy test fixture (already removed/replaced) |
| `7565a5b61614` | `test_operator_checklist.py` | 18 | `generic-api-key` | `test` | 49 | Historical dummy test fixture (already removed/replaced) |
| `7565a5b61614` | `test_print_resilience.py` | 24 | `generic-api-key` | `test` | 49 | Historical dummy test fixture (already removed/replaced) |
| `e4fd7b44968d` | `test_paper_patterns.py` | 27 | `generic-api-key` | `test` | 49 | Historical dummy test fixture (already removed/replaced) |
| `9287e87ac7d8` | `test_fingerprinting_forensics.py` | 29 | `generic-api-key` | `test` | 49 | Historical dummy test fixture (already removed/replaced) |
| `c496e9727a29` | `test_provisioning_suite.py` | 28 | `generic-api-key` (`BASELINE_SECRET_KEY_HASH`) | `24a0` | 64 | Retired USB provisioning test synthetic SHA-256 fixture |

---

## 5. Low / Style / Quality Backlog

| Rule / Category | Count | Scope | Suggested Owner | Priority |
|---|---|---|---|---|
| `ruff` `BLE001` (broad `except Exception`) | `355` | Across ingestion/OCR/UI helpers (critical auth/crypto/audit handlers already log/fail closed) | Backend & OCR Eng | Low / Medium |
| `ruff` `S110` / `S112` (try-except-pass/continue) | `97` (`90` S110, `7` S112) | Remaining OCR/forensic image-decoding heuristics and retired legacy helper fallbacks | OCR / Forensics Eng | Low |
| `ruff` `UP006` / `UP045` / `UP035` / `F401` / `I001` | `~4,400` | Python 3.12 typing syntax modernization, unused imports, import sorting | Code Quality Cleanup | Low |
| `bandit` LOW (`B101` asserts in tests, `B110`, `B311` non-crypto) | `544` | Test files + non-security image heuristics (critical CSPRNG already uses `secrets`/HMAC) | Security / Eng | Info |
