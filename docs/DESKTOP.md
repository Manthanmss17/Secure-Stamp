# SecureStamp Desktop Shell & Sidecar Architecture (`desktop/`)

## 1. Single Frontend Codebase (`VITE_TARGET=web|desktop`)

Both Web and Desktop builds compile from `frontend/src/` using `frontend/src/shared/platform/index.js`:

- **`VITE_TARGET=web` (Vercel / Cloud Browser):**
  - Strips/blocks the Print Operator hardware UI (`IS_DESKTOP === false`).
  - Backend `require_operator` explicitly rejects requests carrying `X-Client-Target: web` with **HTTP `403`**.
- **`VITE_TARGET=desktop` (Windows Print Station via Tauri v2):**
  - Enables the Print Operator console and routes station hardware/GDI requests over the authenticated local loopback sidecar (`invokeDesktopSidecar`).
  - Sends signed/configured `X-Station-Token` identity to the cloud API (`REQUIRE_STATION_IDENTITY=1` enforced in production).

Build commands (from `frontend/`):
```powershell
$env:VITE_TARGET="web"; npm run build
$env:VITE_TARGET="desktop"; npm run build
```

---

## 2. Tauri v2 Container & Sidecar Security Controls

Configuration: `desktop/src-tauri/` (`tauri.conf.json`, `Cargo.toml`, `capabilities/default.json`, `src/main.rs`).

1. **Strict Origin & CSP:** `tauri.conf.json` configures Tauri CSP (`default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`) and narrow capability permissions (`capabilities/default.json` grants minimal core window defaults only — no arbitrary shell-open or filesystem-write grants to remote origins).
2. **Ephemeral Loopback Sidecar (`station_agent/service_runner.py`):**
   - Spawns `station_agent.service_runner` bound exclusively to **`127.0.0.1` on an ephemeral OS-assigned port (`port=0`)** — never `0.0.0.0`.
   - Generates a fresh 256-bit random **`X-Sidecar-Token`** per launch passed to the Tauri shell over authenticated IPC (`get_sidecar_config` Rust command in `main.rs`).
   - Every HTTP request to the sidecar validates `X-Sidecar-Token` via `hmac.compare_digest` (`401` on mismatch) and validates `Origin` against strict Tauri/localhost allowlists (`403` on untrusted origins).
   - Minimal surface: `/health`, `/wal/status`, `/wal/reverify`.
   - **Crash-Loop Backoff:** `run_with_backoff()` supervises the sidecar with exponential backoff (`1s -> 2s -> ... -> 30s`) and preserves `wal_journal.jsonl` so abnormal termination forces operator re-verification before resuming printing.

---

## 3. Packaging, Code Signing & Auto-Update Policy

- Windows installers built via `cargo tauri build` MUST be **Authenticode code-signed** with the institution's EV/hardware code-signing certificate prior to print-room distribution.
- Auto-updates MUST use Tauri's signed updater manifest (`pubkey` embedded in `tauri.conf.json`, HTTPS-only endpoints) with automatic rollback if sidecar `/health` fails post-update.
