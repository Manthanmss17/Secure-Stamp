"""Run 16 isolated mutation probes covering all new routes and v11 security controls.

Operates on a disposable copy of the tracked Python source tree inside TEMP
(never modifies the workspace), runs the exact paired security test suite for each
single-line mutation, and verifies every probe is KILLED (exit code != 0).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List

ROOT_DIR = Path(__file__).resolve().parent.parent


@dataclass
class MutationProbe:
    probe_id: str
    route_or_control: str
    file_rel: str
    target: str
    replacement: str
    test_module: str


PROBES: List[MutationProbe] = [
    MutationProbe(
        "V11-P24-M1",
        "POST /api/v1/stations/{id}/reject auth role",
        "backend/app/api/v1/stations.py",
        'def reject_station_public_key(\n    station_id: str,\n    req: StationRejectRequest,\n    request: Request,\n    approver: Dict[str, Any] = Depends(require_station_approver),',
        'def reject_station_public_key(\n    station_id: str,\n    req: StationRejectRequest,\n    request: Request,\n    approver: Dict[str, Any] = Depends(require_authenticated_actor),',
        "tests/security/test_p2_4_stations_and_jobs.py",
    ),
    MutationProbe(
        "V11-P24-M2",
        "POST /api/v1/stations/{id}/reject min reason check",
        "backend/app/repositories/users_db.py",
        '    if len(clean_reason) < 5:\n        raise HTTPException(status_code=400, detail="Rejection reason must be at least 5 characters.")',
        '    if False:\n        raise HTTPException(status_code=400, detail="Rejection reason must be at least 5 characters.")',
        "tests/security/test_p2_4_stations_and_jobs.py",
    ),
    MutationProbe(
        "V11-P24-M3",
        "POST /api/v1/stations/{id}/approve 24h expiry check",
        "backend/app/repositories/users_db.py",
        '    if st_status == "EXPIRED" or _is_station_pending_expired(st_row):',
        '    if False:',
        "tests/security/test_p2_4_stations_and_jobs.py",
    ),
    MutationProbe(
        "V11-P24-M4",
        "POST /api/v1/stations/{id}/approve proposer != approver check",
        "backend/app/repositories/users_db.py",
        '    if approver == proposer:\n        raise HTTPException(',
        '    if False:\n        raise HTTPException(',
        "tests/security/test_p2_4_stations_and_jobs.py",
    ),
    MutationProbe(
        "V11-P26-M1",
        "Station /operator/station/* X-Forwarded-For bypass",
        "station_agent/api.py",
        '    if request.headers.get("X-Forwarded-For") or request.headers.get("Forwarded"):',
        '    if False:',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M2",
        "POST /api/v1/operator/station/setup operator mismatch",
        "station_agent/api.py",
        '    if req_op != auth_op:\n        raise HTTPException(',
        '    if False:\n        raise HTTPException(',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M3",
        "GET /api/v1/operator/station/local-info role downgrade",
        "station_agent/api.py",
        'def get_station_local_info(\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_operator_auth_only),',
        'def get_station_local_info(\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_authenticated_actor),',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M4",
        "POST /api/v1/operator/station/setup role downgrade",
        "station_agent/api.py",
        'def setup_station_local_keys(\n    req: StationLocalSetupRequest,\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_operator_auth_only),',
        'def setup_station_local_keys(\n    req: StationLocalSetupRequest,\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_authenticated_actor),',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M5",
        "POST /api/v1/operator/station/unlock role downgrade",
        "station_agent/api.py",
        'def unlock_station_keystore_session(\n    req: StationUnlockRequest,\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_operator_auth_only),',
        'def unlock_station_keystore_session(\n    req: StationUnlockRequest,\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_authenticated_actor),',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M6",
        "POST /api/v1/operator/station/lock role downgrade",
        "station_agent/api.py",
        'def lock_station_keystore_session(\n    request: Request,\n    _operator: Dict[str, Any] = Depends(require_operator_auth_only),',
        'def lock_station_keystore_session(\n    request: Request,\n    _operator: Dict[str, Any] = Depends(require_authenticated_actor),',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M7",
        "POST /api/v1/operator/station/sign-assertion role downgrade",
        "station_agent/api.py",
        'def sign_station_assertion_session(\n    req: StationSignAssertionRequest,\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_operator_auth_only),',
        'def sign_station_assertion_session(\n    req: StationSignAssertionRequest,\n    request: Request,\n    operator: Dict[str, Any] = Depends(require_authenticated_actor),',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M8",
        "POST /api/v1/operator/station/sign-assertion idle expiry check",
        "station_agent/station_session.py",
        '        if _expire_if_idle_locked():\n            raise HTTPException(',
        '        if False:\n            raise HTTPException(',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M9",
        "POST /api/v1/operator/station/sign-assertion operator match",
        "station_agent/station_session.py",
        '        if _RAM_SESSION.get("operator_username") != op:\n            raise HTTPException(',
        '        if False:\n            raise HTTPException(',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P26-M10",
        "POST /api/v1/operator/station/setup passphrase min length",
        "station_agent/station_session.py",
        '    if len(passphrase or "") < 8:\n        raise HTTPException(',
        '    if False:\n        raise HTTPException(',
        "tests/security/test_p2_6_station_setup_and_session.py",
    ),
    MutationProbe(
        "V11-P27-M1",
        "GET /api/v1/setup-checklist role downgrade",
        "backend/app/api/v1/institute_admin.py",
        'def get_setup_checklist(actor: Dict[str, Any] = Depends(require_station_approver)):',
        'def get_setup_checklist(actor: Dict[str, Any] = Depends(require_authenticated_actor)):',
        "tests/security/test_p2_7_setup_checklist.py",
    ),
    MutationProbe(
        "V11-P27-M2",
        "GET /api/v1/setup-checklist pilot account detector",
        "backend/app/api/v1/institute_admin.py",
        '    pilot_accounts = [a["username"] for a in accounts if a.get("is_pilot")]',
        '    pilot_accounts = []',
        "tests/security/test_p2_7_setup_checklist.py",
    ),
]


def _copy_minimal_tree(dst: Path) -> None:
    ignore = shutil.ignore_patterns(
        ".git", ".venv", "node_modules", "dist*", "__pycache__",
        ".pytest_cache", "pilot_runtime", "docs", "keys", ".env*", "vault.db*",
    )
    for child in ROOT_DIR.iterdir():
        if child.name in (
            ".git", ".venv", "node_modules", "frontend", "docs",
            "keys", "pilot_runtime", "Start-Pilot.cmd", "Stop-Pilot.cmd",
        ):
            continue
        if child.name.startswith(".env") or child.name.startswith("vault.db"):
            continue
        target = dst / child.name
        if child.is_dir():
            shutil.copytree(child, target, ignore=ignore)
        else:
            shutil.copy2(child, target)
    # Include only lightweight deploy & launcher assets needed by P2.4/P2.8 tests
    for fname in ("Start-Pilot.cmd", "Stop-Pilot.cmd"):
        fp = ROOT_DIR / fname
        if fp.is_file():
            shutil.copy2(fp, dst / fname)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ss_v11_mut_") as tmp:
        work = Path(tmp) / "repo"
        work.mkdir(parents=True, exist_ok=True)
        _copy_minimal_tree(work)

        # Ensure imports resolve exclusively to temp copy
        env = {
            **os.environ,
            "PYTHONPATH": str(work),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        results = []
        survivors = []
        for probe in PROBES:
            fp = work / probe.file_rel
            orig = fp.read_text(encoding="utf-8")
            count = orig.count(probe.target)
            if count != 1:
                raise RuntimeError(f"Probe {probe.probe_id} target count={count} in {probe.file_rel}")
            mutated = orig.replace(probe.target, probe.replacement, 1)
            fp.write_text(mutated, encoding="utf-8")
            try:
                proc = subprocess.run(
                    [sys.executable, probe.test_module],
                    cwd=str(work),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
            finally:
                fp.write_text(orig, encoding="utf-8")
            status = "KILLED" if proc.returncode != 0 else "SURVIVED"
            results.append((probe.probe_id, probe.route_or_control, probe.test_module, status))
            if status != "KILLED":
                survivors.append(probe.probe_id)
            print(f"[{status}] {probe.probe_id:11s} | {probe.route_or_control:56s} | {probe.test_module}", flush=True)

        print(f"\nSummary: {len(results) - len(survivors)}/{len(results)} KILLED, {len(survivors)} SURVIVED")
        return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main())
