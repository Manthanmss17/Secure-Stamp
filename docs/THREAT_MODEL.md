# SecureStamp Threat Model

## 1. Protected Assets

1. **Unprinted Question Bank Plaintext:** Exam questions, options, diagrams, and answers stored encrypted in `vault.db` / Supabase `questions`.
2. **Station ML-KEM-768 Private Keys (`sk`):** Wrapped at rest under operator passwords with Argon2id; unwrapped only in volatile print-station RAM during active printing.
3. **Signing & Authentication Keys:** `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY` (Ed25519 seed), `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`, and `SUPABASE_SERVICE_KEY`.
4. **Exam Paper Layout & Selection Integrity:** COE blueprint metadata (`pattern_hash`, `paper_size`, `copies`) and CSPRNG selection fairness (`[check Noise]` + `seed_commitment`).
5. **Audit Trail & Forensic Evidence:** Local/cloud `audit_logs` chains and `forensic_storage` uploaded leak evidence.

---

## 2. Trust Boundaries

| Boundary | Components Inside vs Outside | Primary Controls |
| :--- | :--- | :--- |
| **B1: Browser <-> Cloud API** | Untrusted browser/network vs FastAPI backend | `HttpOnly; Secure; SameSite=Strict` cookies, `X-CSRF-Token`, strict `CORS_ALLOWED_ORIGINS`, CSP/HSTS/`X-Frame-Options: DENY`, rate limits + backoff, Pydantic `extra="forbid"`, upload size/page/pixel caps. |
| **B2: Role Isolation** | `TEACHER` / `COE` / `INSTITUTE_ADMIN` / `PRINT_OPERATOR` | Server-verified JWT + `token_version` + active status + access windows; operator routes reject `X-Client-Target=web` (`403`) and require `X-Station-Token` in production. |
| **B3: Backend <-> Database** | Backend `service_role` vs anonymous/leaked anon keys | RLS enabled on all 18 `public.*` Supabase tables (`service_role` only); backend refuses `SUPABASE_ANON_KEY`; CI schema test verifies `relrowsecurity = true`. |
| **B4: Cloud Server <-> Print Station** | Cloud host vs Windows Tauri Desktop + `station_agent` | Under D1(B), server stores only `pk` and multi-recipient ciphertexts; private keys stay on station; jobs verified offline via Ed25519 signature, expiry, `pattern_hash`, and server lock state. |
| **B5: Station Sidecar IPC** | Local Windows host vs Tauri WebView -> `service_runner` | Bound strictly to `127.0.0.1` ephemeral port; per-launch random `X-Sidecar-Token`; strict Tauri `Origin` check; narrow endpoint allowlist. |

---

## 3. Threat Scenarios & Mitigations

- **T1 — Unauthenticated API / Role Bypass (Fixed: `S2, S3, S4, S7, S8, R-01`):**
  Every API route (verified via `scripts/verify_route_auth.py`) enforces explicit session authentication and RBAC. Shared `'1234'` client checks and `X-Admin-Password` headers are removed.
- **T2 — Cloud DB Key Leakage via Anon Key (Fixed: `W-01, U7, D1(B)`):**
  All 18 tables deny `anon` and `authenticated` via RLS; wrapped station keys are Argon2id-encrypted on station or per-recipient under D1(B), preventing offline brute-force from exposed anon clients.
- **T3 — Forensic Route Path Traversal / DoS (Fixed: `F-01, F-05, F-08`):**
  `DELETE /api/v1/forensics/{investigation_id}` validates `^INV-[A-F0-9]{12}$` and `os.path.commonpath` containment before filesystem cleanup; uploads stream with 25 MB limit, `MAX_PAGES=50`, `MAX_IMAGE_PIXELS` bomb checks, and cleanup on parse errors.
- **T4 — Forged Job / Replay Printing (Fixed: `J-01, J-02, U5`):**
  Jobs carry Ed25519 signatures over `pattern_hash`, `paper_size`, `selected_qids_lock_digest`, and `exp`. Single-use print state is locked atomically on the server with `BEGIN IMMEDIATE` and idempotency keys.
- **T5 — Audit Log Tampering or Silent Cloud Drops (Fixed: `A-01, A-02, U10`):**
  Entries use keyed HMAC (`AUDIT_SIGNING_KEY`) + hash chain + `.head.json` truncation anchor, synchronized to `public.audit_logs` with persistent offline retry queues.
- **T6 — False Leak Attribution Harming Innocent Staff (Fixed: `F-02, F-03, F-04, F-09`):**
  Correlation fallbacks cannot fabricate `hmac_prefix`; `PROBABLE_MATCH` is never promoted to `VERIFIED`; `pdf_hash_match=False` downgrades copied-QR matches; Layer 3 is disabled by default; reports carry a mandatory *"indicative, not proof — human review required"* warning.

---

## 4. Residual Risks & Explicit Non-Goals

1. **Physical Optical / Acoustic Capture:** A rogue print-room operator holding a physical camera or phone near the output tray is out of software prevention scope; Layer 1/2A/2B/QIMG watermarking provides forensic *deterrence and post-incident attribution*, not optical DRM.
2. **Compromised Station OS Admin:** Because the Print Operator physically logs into Windows, filename/process/overlay checks (`printer_health.py`) are hardening guardrails rather than unbreakable enforcement if an attacker has physical `SYSTEM` access to the print PC.
3. **OS Print Spooler & SSD Wear-Leveling:** Windows GDI subsystems or printer internal storage may retain transient remnants (`docs/PRINTER_SECURITY.md`). BitLocker + printer disk wipe + locked print rooms are mandatory operational controls.
4. **Offline Security Scanners (`G-02`):** `pip-audit`, `npm audit`, `gitleaks`, `bandit`, `trufflehog`, and `trivy` are wired into `.github/workflows/ci.yml` and must be executed in an online CI runner because this local verification sandbox had no internet access.
