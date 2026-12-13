# SecureStamp Station Agent (`station_agent/`)

`station_agent/` is the standalone Windows Print Station runtime replacing the retired USB/pendrive `edge_node/` workflow. (`edge_node/*` now contains compatibility proxy shims forwarding cleanly to `station_agent/*`.)

## Security & Operational Properties
1. **No USB Pendrives / No Raspberry Pi / No RSA-2048:** Station keys live locally in Argon2id-wrapped `D1(B)` bundles (`crypto_core.unwrap_private_key`); the **printer** (USB cable or IPPS/VLAN TCP 9100) is the sole physical hardware dependency.
2. **RAM-Only PDF Rendering & Windows GDI Streaming (`paper_builder.py`):** Compiles 300 DPI watermarked pages directly in RAM and streams page-by-page to GDI without writing plaintext `./out/*.pdf` files to disk.
3. **Server-Side Single-Use Lifecycle (`job_verify.py`, `print_jobs`):** Validates Ed25519 job signatures, `pattern_hash`, `paper_size`, `not_before`/`exp`, and server `PRINTING_IN_PROGRESS` atomic locks (`U5`).
4. **Cloud-Synced Audit Trail (`audit_emitter.py`):** Emits keyed HMAC events to `public.audit_logs` + hash-chained local JSONL, with automatic persistent retry (`flush_offline_queue`).
5. **Crash-Recovery WAL (`wal_journal.py`):** Writes fsync'd `BEGIN` / `CHECKPOINT` / `COMMIT` records and halts printing after abnormal termination until the operator completes physical reconciliation.
6. **Hardened Tauri Loopback Sidecar (`service_runner.py`):** Binds strictly to `127.0.0.1` on an ephemeral port with per-launch `X-Sidecar-Token` and `Origin` allowlisting.

## Verification Commands
```powershell
.\.venv\Scripts\python.exe station_agent/edge_selftest.py
```
See [`docs/PRINTER_SECURITY.md`](../docs/PRINTER_SECURITY.md) and [`docs/DESKTOP.md`](../docs/DESKTOP.md).
