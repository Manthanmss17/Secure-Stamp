# `edge_node/` (Compatibility Shim Package)

`edge_node/` has been superseded by [`station_agent/`](../station_agent/README.md) as part of USB pendrive, Raspberry Pi, and legacy RSA-2048 retirement.

All remaining modules inside `edge_node/` (`audit_emitter.py`, `edge_main.py`, `edge_selftest.py`, `job_verify.py`, `paper_builder.py`, `printer_health.py`, `selection.py`) act as direct module proxies to `station_agent.*`.

Removed USB-era modules (`drive_detect.py`, `key_source.py`, `rearm.py`) and local `edge_state/state.json` replay tracking are permanently retired. See [`docs/RUNBOOK.md`](../docs/RUNBOOK.md) and [`docs/PRINTER_SECURITY.md`](../docs/PRINTER_SECURITY.md).
