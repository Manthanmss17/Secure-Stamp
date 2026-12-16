#!/usr/bin/env python3
"""
scripts/pilot_preflight.py
Read-only Windows host prerequisite checker for the SecureStamp first dummy-paper pilot.
Prints PASS / WARN / FAIL per item along with exact remediation commands (never installs software).
"""

import argparse
import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _run_cmd(cmd: List[str], timeout: int = 8) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout + "\n" + p.stderr).strip()
    except Exception as exc:
        return 127, str(exc)


def _check_docker() -> Dict[str, Any]:
    rc, out = _run_cmd(["docker", "info", "--format", "{{.ServerVersion}}|{{.MemTotal}}|{{.NCPU}}"], timeout=6)
    if rc == 0 and "|" in out:
        ver, mem_b, ncpu = out.splitlines()[0].split("|")[:3]
        mem_gb = round(int(mem_b or 0) / (1024**3), 2)
        return {"id": "docker", "status": "PASS", "detail": f"Docker Engine {ver} running ({ncpu} vCPUs, {mem_gb} GiB VM RAM)", "fix": ""}
    return {
        "id": "docker",
        "status": "FAIL",
        "detail": f"Docker daemon unreachable ({out[:120]})",
        "fix": "Start Docker Desktop (or install: winget install Docker.DockerDesktop) and wait for Linux engine.",
    }


def _check_disk(target_dir: Path) -> Dict[str, Any]:
    try:
        usage = shutil.disk_usage(str(target_dir if target_dir.exists() else ROOT))
        free_gb = round(usage.free / (1024**3), 2)
        status = "PASS" if free_gb >= 15.0 else ("WARN" if free_gb >= 8.0 else "FAIL")
        return {
            "id": "disk",
            "status": status,
            "detail": f"{free_gb} GB free on target drive",
            "fix": "" if status == "PASS" else "Free at least 15 GB disk space and run `docker system prune`.",
        }
    except Exception as exc:
        return {"id": "disk", "status": "FAIL", "detail": str(exc), "fix": "Verify target path drive exists."}


def _check_memory() -> Dict[str, Any]:
    if os.name == "nt":
        class _MEMSTAT(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        st = _MEMSTAT()
        st.dwLength = ctypes.sizeof(_MEMSTAT)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
        total_gb = round(st.ullTotalPhys / (1024**3), 2)
        avail_gb = round(st.ullAvailPhys / (1024**3), 2)
        status = "PASS" if total_gb >= 7.5 else "WARN"
        return {
            "id": "memory",
            "status": status,
            "detail": f"{avail_gb} GB available / {total_gb} GB total host RAM",
            "fix": "" if status == "PASS" else "Close heavy apps before running Docker + Station Agent (>= 8 GB RAM recommended).",
        }
    return {"id": "memory", "status": "WARN", "detail": "Non-Windows memory check skipped", "fix": ""}


def _check_python_and_node() -> List[Dict[str, Any]]:
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 12)
    py_res = {
        "id": "python",
        "status": "PASS" if py_ok else "FAIL",
        "detail": f"Python {py_ver} ({sys.executable})",
        "fix": "" if py_ok else "winget install Python.Python.3.12",
    }

    rc, node_out = _run_cmd(["node", "--version"], timeout=5)
    node_ver = node_out.splitlines()[0].strip() if rc == 0 else ""
    node_ok = rc == 0 and node_ver.startswith(("v20.", "v22.", "v24."))
    node_res = {
        "id": "node",
        "status": "PASS" if node_ok else "FAIL",
        "detail": f"Node {node_ver}" if rc == 0 else "Node.js missing",
        "fix": "" if node_ok else "winget install OpenJS.NodeJS.LTS",
    }
    return [py_res, node_res]


def _check_liboqs() -> Dict[str, Any]:
    candidates = []
    env_dir = (os.environ.get("OQS_INSTALL_PATH") or "").strip()
    if env_dir:
        candidates.append(Path(env_dir) / "bin" / "oqs.dll")
    candidates.append(Path(r"C:\opt\liboqs\bin\oqs.dll"))
    found_dll: Optional[str] = next((str(p) for p in candidates if p.exists()), None)
    if not found_dll:
        rc_w, out_w = _run_cmd(["where.exe", "oqs.dll"], timeout=4)
        if rc_w == 0 and out_w:
            found_dll = out_w.splitlines()[0].strip()

    try:
        import encryption_engine.crypto_core as cc
        res = cc.mlkem_boot_self_test()
        return {
            "id": "liboqs",
            "status": "PASS" if res.get("constant_time") else "WARN",
            "detail": f"oqs.dll={found_dll or 'path'} | mlkem_boot_self_test={res.get('status')} backend={res.get('backend')} constant_time={res.get('constant_time')}",
            "fix": "" if res.get("constant_time") else "Build oqs.dll + liboqs-python 0.12.0 per docs/RUNBOOK.md Section 7 before live exams.",
        }
    except Exception as exc:
        return {
            "id": "liboqs",
            "status": "FAIL",
            "detail": f"oqs.dll={'FOUND ' + found_dll if found_dll else 'MISSING'}; production mlkem_boot_self_test() failed: {str(exc)[:140]}",
            "fix": "Follow docs/RUNBOOK.md Section 7 (install CMake `winget install Kitware.CMake` + MSVC Build Tools, compile liboqs 0.12.0 -> C:\\opt\\liboqs, install liboqs-python 0.12.0). For non-exam pilot ONLY with kyber_py fallback, set SECURESTAMP_ENV=test explicitly on the station.",
        }


def _check_desktop_toolchain() -> Dict[str, Any]:
    cargo = shutil.which("cargo")
    rustc = shutil.which("rustc")
    vcvars = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat")
    vcvars_comm = Path(r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat")
    has_msvc = vcvars.exists() or vcvars_comm.exists() or bool(shutil.which("cl"))
    if cargo and rustc and has_msvc:
        return {"id": "desktop_toolchain", "status": "PASS", "detail": f"cargo={cargo}, rustc={rustc}, MSVC found", "fix": ""}
    missing = []
    fixes = []
    if not (cargo and rustc):
        missing.append("Rust/Cargo")
        fixes.append("winget install Rustlang.Rustup")
    if not has_msvc:
        missing.append("MSVC C++ Build Tools")
        fixes.append("winget install Microsoft.VisualStudio.2022.BuildTools")
    return {
        "id": "desktop_toolchain",
        "status": "FAIL",
        "detail": f"Missing desktop build tools: {', '.join(missing)} (has_msvc={has_msvc})",
        "fix": " ; ".join(fixes) + " (or use fallback Vite desktop preview + native `uvicorn station_agent.api:station_app` for dummy pilot)",
    }


def _check_ntp() -> Dict[str, Any]:
    if os.name != "nt":
        return {"id": "ntp", "status": "WARN", "detail": "Non-Windows NTP check skipped", "fix": ""}
    rc, out = _run_cmd(["w32tm", "/query", "/status"], timeout=5)
    if rc == 0 and "Stratum" in out:
        source_line = next((ln.strip() for ln in out.splitlines() if "Source:" in ln), "Source: unknown")
        sync_line = next((ln.strip() for ln in out.splitlines() if "Last Successful Sync Time:" in ln), "")
        return {"id": "ntp", "status": "PASS", "detail": f"w32tm active ({source_line}; {sync_line})", "fix": ""}
    return {
        "id": "ntp",
        "status": "FAIL",
        "detail": f"w32tm query failed ({out[:120]})",
        "fix": "Run in elevated PowerShell: w32tm /config /syncfromflags:domhier /update; net start w32time; w32tm /resync",
    }


def _check_bitlocker(target_dir: Path) -> Dict[str, Any]:
    if os.name != "nt":
        return {"id": "bitlocker", "status": "WARN", "detail": "Non-Windows BitLocker check skipped", "fix": ""}
    drive = Path(target_dir if target_dir.exists() else ROOT).drive or "C:"
    drive_arg = drive.rstrip("\\") + "\\"
    ps_cmd = (
        f"(New-Object -ComObject Shell.Application).NameSpace('{drive_arg}').Self."
        "ExtendedProperty('System.Volume.BitLockerProtection')"
    )
    rc, out = _run_cmd(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=6)
    val = out.splitlines()[0].strip() if rc == 0 and out.strip() else ""
    if val in ("1", "3", "5"):
        return {"id": "bitlocker", "status": "PASS", "detail": f"BitLocker active on {drive_arg} (code={val})", "fix": ""}
    if val in ("0", "2", "4", "6"):
        return {
            "id": "bitlocker",
            "status": "WARN",
            "detail": f"BitLocker NOT enabled/active on {drive_arg} (code={val})",
            "fix": f"Enable BitLocker before any real exam papers (`Enable-BitLocker -MountPoint {drive} -EncryptionMethod XtsAes256 -UsedSpaceOnly` in elevated PowerShell).",
        }
    return {
        "id": "bitlocker",
        "status": "WARN",
        "detail": f"BitLocker status indeterminate ({out[:100]})",
        "fix": "Verify in elevated PowerShell: manage-bde -status",
    }


def _check_printers() -> Dict[str, Any]:
    try:
        from station_agent import printer_health as ph
        summary = []
        real_count = 0
        if os.name == "nt":
            rc, out = _run_cmd(
                ["powershell", "-NoProfile", "-Command", "Get-Printer | ForEach-Object { \"$($_.Name)|$($_.PortName)\" }"],
                timeout=8,
            )
            if rc == 0:
                for line in out.splitlines():
                    if "|" not in line:
                        continue
                    n, p = line.split("|", 1)
                    n_s, p_s = n.strip(), p.strip()
                    tr = ph.classify_printer_transport(n_s, p_s) if hasattr(ph, "classify_printer_transport") else {}
                    kind = (tr.get("kind") if isinstance(tr, dict) else "") or (
                        "USB" if p_s.upper().startswith("USB")
                        else ("NETWORK" if any(k in p_s.upper() for k in ("WSD", "IP_", "TCP")) else "VIRTUAL")
                    )
                    if kind not in ("VIRTUAL", "UNKNOWN"):
                        real_count += 1
                    summary.append(f"{n_s}[{kind}:{p_s or '?'}]")
        if not summary:
            from station_agent import paper_builder as pb
            raw_obj = pb.list_available_printers()
            plist = raw_obj.get("printers", []) if isinstance(raw_obj, dict) else (raw_obj or [])
            for pr in plist:
                name = pr.get("name", "") if isinstance(pr, dict) else str(pr)
                port = pr.get("port", "") if isinstance(pr, dict) else ""
                kind = "VIRTUAL" if any(v in name.lower() for v in ("pdf", "xps", "onenote", "fax")) else "PHYSICAL"
                if kind != "VIRTUAL":
                    real_count += 1
                summary.append(f"{name}[{kind}:{port or '?'}]")
        return {
            "id": "printers",
            "status": "PASS" if real_count >= 1 else "WARN",
            "detail": f"{len(summary)} total ({real_count} physical): " + "; ".join(summary[:8]),
            "fix": "" if real_count >= 1 else "Connect and power on a physical USB/network printer before pilot printing.",
        }
    except Exception as exc:
        return {"id": "printers", "status": "WARN", "detail": f"Printer probe error: {exc}", "fix": "Run `Get-Printer | Select Name,PortName` in PowerShell."}


def _check_pilot_dir_clean(pilot_dir: Path) -> Dict[str, Any]:
    dotenv_in_pilot = pilot_dir / ".env"
    if dotenv_in_pilot.exists():
        return {
            "id": "pilot_dir_clean",
            "status": "FAIL",
            "detail": f"Plaintext .env found in pilot folder: {dotenv_in_pilot}",
            "fix": "Remove .env from the pilot folder and generate throwaway secrets via `python scripts/generate_pilot_env.py`.",
        }
    repo_env = ROOT / ".env"
    note = "clean"
    if repo_env.exists():
        # Check variable NAMES only; never read values
        names = [
            ln.split("=", 1)[0].strip()
            for ln in repo_env.read_text(encoding="utf-8", errors="ignore").splitlines()
            if "=" in ln and not ln.strip().startswith("#")
        ]
        note = f"pilot dir clean (repo root .env exists with {len(names)} keys; kept untouched outside pilot)"
    return {"id": "pilot_dir_clean", "status": "PASS", "detail": note, "fix": ""}


def run_preflight(pilot_dir: Optional[Path] = None) -> Dict[str, Any]:
    eff_pilot = Path(pilot_dir) if pilot_dir else Path(os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or str(ROOT / "pilot_runtime")) / "SecureStampPilot"
    checks = [
        _check_docker(),
        _check_disk(eff_pilot),
        _check_memory(),
        *_check_python_and_node(),
        _check_liboqs(),
        _check_desktop_toolchain(),
        _check_ntp(),
        _check_bitlocker(eff_pilot),
        _check_printers(),
        _check_pilot_dir_clean(eff_pilot),
    ]
    return {"pilot_dir": str(eff_pilot), "checks": checks}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only preflight check for SecureStamp first pilot.")
    ap.add_argument("--pilot-dir", default="", help="Dedicated pilot runtime directory to check for clean state.")
    ap.add_argument("--json", action="store_true", help="Print JSON summary.")
    args = ap.parse_args(argv)

    res = run_preflight(Path(args.pilot_dir) if args.pilot_dir else None)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"SecureStamp Pilot Preflight (pilot_dir={res['pilot_dir']})")
        for c in res["checks"]:
            print(f"  [{c['status']:<4}] {c['id']:<18} :: {c['detail']}")
            if c.get("fix"):
                print(f"         FIX -> {c['fix']}")
    fails = sum(1 for c in res["checks"] if c["status"] == "FAIL")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
