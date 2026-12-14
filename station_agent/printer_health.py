"""
station_agent/printer_health.py
Automated Pre-Print Hardware, RAM, Background Process & Workspace Lockdown Probes
for the Print Operator workstation (Windows-first with cross-platform fallbacks for CI).

Strict Safety Rules:
- Never terminates critical Windows OS processes, Windows Print Spooler (spoolsv.exe),
  database engines (mysqld.exe, postgres.exe), SecureStamp runtime PIDs/interpreters,
  active web browsers, or remote-control tools.
- Remote sessions, multiple Windows Virtual Desktops, third-party topmost overlays,
  critical low RAM (< 768 MB), and offline/paper-out/no-toner printers fail closed ("BLOCK").
"""

from __future__ import annotations

import csv
import ctypes
import datetime
import io
import os
import re
import socket
import subprocess
import time
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None  # type: ignore


RAM_PASS_MIN_MB = 1536.0
RAM_WARN_MIN_MB = 768.0
HIGH_RAM_THRESHOLD_MB = 120.0

RAM_WATCHDOG_PAUSE_MB = int(os.getenv("RAM_WATCHDOG_PAUSE_MB", "768"))
RAM_WATCHDOG_RESUME_MB = int(os.getenv("RAM_WATCHDOG_RESUME_MB", "1024"))
RAM_WATCHDOG_POLL_SEC = float(os.getenv("RAM_WATCHDOG_POLL_SEC", "2.0"))
RAM_WATCHDOG_TIMEOUT_SEC = float(os.getenv("RAM_WATCHDOG_TIMEOUT_SEC", "120.0"))

# ── Windows Spooler Status Bitmasks ─────────────────────────────────────────
PRINTER_STATUS_PAUSED = 0x00000001
PRINTER_STATUS_ERROR = 0x00000002
PRINTER_STATUS_PAPER_JAM = 0x00000008
PRINTER_STATUS_PAPER_OUT = 0x00000010
PRINTER_STATUS_MANUAL_FEED = 0x00000020
PRINTER_STATUS_PAPER_PROBLEM = 0x00000040
PRINTER_STATUS_OFFLINE = 0x00000080
PRINTER_STATUS_OUTPUT_BIN_FULL = 0x00000800
PRINTER_STATUS_NOT_AVAILABLE = 0x00001000
PRINTER_STATUS_TONER_LOW = 0x00020000
PRINTER_STATUS_NO_TONER = 0x00040000
PRINTER_STATUS_USER_INTERVENTION = 0x00100000
PRINTER_STATUS_DOOR_OPEN = 0x00400000

PRINTER_ATTRIBUTE_DIRECT = 0x00000002
PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS = 0x00000100
PRINTER_ATTRIBUTE_WORK_OFFLINE = 0x00000400
PRINTER_CONTROL_PURGE = 3
PRINTER_CONTROL_CANCEL = 3

DMPAPER_A4 = 9
DMPAPER_LETTER = 1
DMPAPER_LEGAL = 5


def _expected_paper_to_devmode(expected_paper_size: Optional[str]) -> Tuple[str, int]:
    low = str(expected_paper_size or "A4").strip().lower()
    if "letter" in low:
        return "Letter", DMPAPER_LETTER
    if "legal" in low:
        return "Legal", DMPAPER_LEGAL
    return "A4", DMPAPER_A4

# ── Process Safety Allowlists / Denylists ───────────────────────────────────
PROTECTED_OS_AND_RUNTIME: FrozenSet[str] = frozenset({
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "winlogon.exe",
    "spoolsv.exe",
    "mysqld.exe",
    "postgres.exe",
    "python.exe",
    "pythonw.exe",
    "uvicorn.exe",
    "node.exe",
    "conhost.exe",
    "audiodg.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "taskmgr.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
})

BROWSER_EXECUTABLES: FrozenSet[str] = frozenset({
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "iexplore.exe",
})

HEAVY_BACKGROUND_APPS: FrozenSet[str] = frozenset({
    "discord.exe",
    "spotify.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "teams.exe",
    "ms-teams.exe",
    "zoom.exe",
    "slack.exe",
    "onedrive.exe",
    "vlc.exe",
    "obs64.exe",
    "obs32.exe",
    "epicgameslauncher.exe",
    "skype.exe",
    "whatsapp.exe",
    "whatsapp.root.exe",
    "telegram.exe",
    "notion.exe",
    "code.exe",
    "cursor.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "acrord32.exe",
    "ms-photos.exe",
    "mspaint.exe",
    "notepad.exe",
})

CAPTURE_OVERLAY_APPS: FrozenSet[str] = frozenset({
    "snippingtool.exe",
    "screenclippinghost.exe",
    "sharex.exe",
    "greenshot.exe",
    "lightshot.exe",
    "bandicam.exe",
    "camtasia.exe",
    "gamebar.exe",
    "gamebarftserver.exe",
})

REMOTE_SESSION_TOOLS: FrozenSet[str] = frozenset({
    "anydesk.exe",
    "teamviewer.exe",
    "rustdesk.exe",
    "parsec.exe",
    "ultravnc.exe",
    "tightvnc.exe",
})

VIRTUAL_PRINTER_NAMES: FrozenSet[str] = frozenset({
    "microsoft print to pdf",
    "microsoft xps document writer",
    "foxit pdf editor printer",
    "adobe pdf",
    "onenote (desktop)",
    "send to onenote",
    "fax",
})

PROTECTED_SHELL_WINDOW_CLASSES: FrozenSet[str] = frozenset({
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Progman",
    "WorkerW",
    "Button",
    "Windows.UI.Core.CoreWindow",
})


class _MEMORYSTATUSEX(ctypes.Structure):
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


def _get_protected_pids() -> Set[int]:
    """Returns PIDs that must never be terminated (current process, parent, Windows System PIDs)."""
    protected: Set[int] = {0, 4, os.getpid()}
    ppid = os.getppid()
    if ppid and ppid > 0:
        protected.add(ppid)
    if psutil is not None:
        try:
            proc = psutil.Process(os.getpid())
            for ancestor in proc.parents():
                protected.add(ancestor.pid)
        except Exception:
            pass
    return protected


def _query_memory_status() -> Tuple[float, float, float]:
    """
    Returns (available_mb, total_mb, memory_load_pct) using Windows GlobalMemoryStatusEx,
    falling back cleanly to psutil or /proc/meminfo on non-Windows hosts.
    """
    if os.name == "nt" and hasattr(ctypes, "windll"):
        try:
            mem = _MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                avail_mb = mem.ullAvailPhys / (1024.0 * 1024.0)
                total_mb = mem.ullTotalPhys / (1024.0 * 1024.0)
                return avail_mb, total_mb, float(mem.dwMemoryLoad)
        except Exception:
            pass

    if psutil is not None:
        vm = psutil.virtual_memory()
        return vm.available / (1024.0 * 1024.0), vm.total / (1024.0 * 1024.0), float(vm.percent)

    if os.path.exists("/proc/meminfo"):
        info: Dict[str, float] = {}
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    num_m = re.search(r"(\d+)", parts[1])
                    if num_m:
                        info[parts[0].strip()] = float(num_m.group(1)) / 1024.0
        total_mb = info.get("MemTotal", 0.0)
        avail_mb = info.get("MemAvailable", info.get("MemFree", 0.0))
        load_pct = ((total_mb - avail_mb) / total_mb * 100.0) if total_mb > 0 else 0.0
        return avail_mb, total_mb, load_pct

    return 2048.0, 4096.0, 50.0


def check_ram_availability() -> Dict[str, Any]:
    """Checks physical RAM headroom for ephemeral in-memory PDF compilation."""
    avail_mb, total_mb, load_pct = _query_memory_status()
    avail_round = round(float(avail_mb), 1)
    total_round = round(float(total_mb), 1)
    load_round = round(float(load_pct), 1)

    if avail_mb >= RAM_PASS_MIN_MB:
        status = "PASS"
        msg = f"{avail_round:.0f} MB Free • Auto-Verified"
    elif avail_mb >= RAM_WARN_MIN_MB:
        status = "WARN"
        msg = f"Moderate RAM headroom ({avail_round:.0f} MB free < 1536 MB) — close extra apps if needed"
    else:
        status = "BLOCK"
        msg = f"Critical low RAM ({avail_round:.0f} MB free < 768 MB) — free memory before printing"

    return {
        "available_mb": avail_round,
        "total_mb": total_round,
        "memory_load_pct": load_round,
        "status": status,
        "message": msg,
    }


def evaluate_mid_print_ram() -> Dict[str, Any]:
    """
    Evaluates live physical RAM between copies against hysteresis thresholds
    (RAM_WATCHDOG_PAUSE_MB < RAM_WATCHDOG_RESUME_MB) to prevent pause/resume flapping.
    """
    avail_mb, total_mb, _ = _query_memory_status()
    avail_round = round(float(avail_mb), 1)
    total_round = round(float(total_mb), 1)
    pause_mb = int(os.getenv("RAM_WATCHDOG_PAUSE_MB", str(RAM_WATCHDOG_PAUSE_MB)))
    resume_mb = int(os.getenv("RAM_WATCHDOG_RESUME_MB", str(RAM_WATCHDOG_RESUME_MB)))
    # Allow runtime module-level attribute overrides in tests even if env var is set/unset
    if RAM_WATCHDOG_PAUSE_MB != 768 or "RAM_WATCHDOG_PAUSE_MB" not in os.environ:
        pause_mb = int(RAM_WATCHDOG_PAUSE_MB)
    if RAM_WATCHDOG_RESUME_MB != 1024 or "RAM_WATCHDOG_RESUME_MB" not in os.environ:
        resume_mb = int(RAM_WATCHDOG_RESUME_MB)
    return {
        "available_mb": avail_round,
        "total_mb": total_round,
        "pause_threshold_mb": pause_mb,
        "resume_threshold_mb": resume_mb,
        "needs_pause": avail_round < pause_mb,
        "can_resume": avail_round >= resume_mb,
    }


_AUTHENTICODE_CACHE: Dict[str, Optional[bool]] = {}


_WINDOWS_OS_SYSTEM_BINARIES: FrozenSet[str] = frozenset({
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "winlogon.exe",
    "spoolsv.exe",
    "conhost.exe",
    "audiodg.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "taskmgr.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
})

_SUSPICIOUS_WRITABLE_DIR_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "/tmp/",
    "/var/tmp/",
)


def _is_trusted_windows_system_path(exe_path: str) -> bool:
    norm = os.path.normpath((exe_path or "").strip()).lower()
    if not norm:
        return False
    sys_root = os.path.normpath(os.environ.get("SystemRoot") or r"C:\Windows").lower()
    allowed_roots = (
        sys_root + os.sep,
        r"c:\windows" + os.sep,
        r"c:\program files" + os.sep,
        r"c:\program files (x86)" + os.sep,
    )
    return any(norm.startswith(root) for root in allowed_roots)


def probe_authenticode_signed(exe_path: str) -> Optional[bool]:
    """
    Checks whether a Windows executable carries a valid Authenticode signature (U9).
    Uses PowerShell Get-AuthenticodeSignature cached per exe_path on Windows;
    returns None on non-Windows or missing paths.
    """
    clean_p = (exe_path or "").strip()
    if not clean_p or not os.path.isfile(clean_p) or os.name != "nt":
        return None
    low_p = clean_p.lower()
    if low_p in _AUTHENTICODE_CACHE:
        return _AUTHENTICODE_CACHE[low_p]
    try:
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"(Get-AuthenticodeSignature -FilePath '{clean_p.replace(chr(39), chr(39)*2)}').Status",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        ok = res.stdout.strip().lower() == "valid"
        _AUTHENTICODE_CACHE[low_p] = ok
        return ok
    except Exception:
        _AUTHENTICODE_CACHE[low_p] = None
        return None


def _enumerate_processes() -> List[Dict[str, Any]]:
    """Enumerates running processes (with exe path and parent PID telemetry when available)."""
    procs: List[Dict[str, Any]] = []
    if psutil is not None:
        for p in psutil.process_iter(["pid", "ppid", "name", "exe", "memory_info"]):
            try:
                info = p.info
                pid = int(info.get("pid") or 0)
                ppid = int(info.get("ppid") or 0)
                name = str(info.get("name") or "").strip()
                exe_path = str(info.get("exe") or "").strip()
                if not name or pid <= 0:
                    continue
                mi = info.get("memory_info")
                rss_mb = (mi.rss / (1024.0 * 1024.0)) if mi else 0.0
                procs.append({
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "exe_path": exe_path,
                    "authenticode_verified": _AUTHENTICODE_CACHE.get(exe_path.lower()) if exe_path else None,
                    "memory_mb": round(rss_mb, 1),
                })
            except Exception:
                continue
        if procs:
            return procs

    if os.name == "nt":
        try:
            res = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            reader = csv.reader(io.StringIO(res.stdout))
            for row in reader:
                if len(row) < 5:
                    continue
                name = row[0].strip()
                try:
                    pid = int(row[1].strip())
                except ValueError:
                    continue
                mem_digits = re.sub(r"[^\d]", "", row[4])
                mem_kb = float(mem_digits) if mem_digits else 0.0
                procs.append({"pid": pid, "name": name, "memory_mb": round(mem_kb / 1024.0, 1)})
        except Exception:
            pass
    return procs


def _is_remote_desktop_session() -> bool:
    """Returns True when running inside an active Windows RDP/remote session (SM_REMOTESESSION)."""
    if os.name == "nt" and hasattr(ctypes, "windll"):
        try:
            return bool(ctypes.windll.user32.GetSystemMetrics(0x1000) != 0)
        except Exception:
            return False
    return False


def scan_background_apps() -> Dict[str, Any]:
    """
    Scans running processes for:
      - Remote desktop / screen-sharing tools (BLOCK, never auto-stopped)
      - Screen-capture / overlay utilities (auto_stoppable=True)
      - Heavy background applications (auto_stoppable=True)
      - High-RAM browsers or unrecognized processes >= 120 MB (manual_required, auto_stoppable=False)
    Critical OS, spooler, database, and SecureStamp runtime processes are strictly excluded.
    """
    protected_pids = _get_protected_pids()
    remote_session = _is_remote_desktop_session()

    flagged: List[Dict[str, Any]] = []
    auto_stoppable: List[Dict[str, Any]] = []
    manual_required: List[Dict[str, Any]] = []
    remote_tools: List[Dict[str, Any]] = []
    capture_overlays: List[Dict[str, Any]] = []
    untrusted_processes: List[Dict[str, Any]] = []
    unsigned_risk_processes: List[Dict[str, Any]] = []

    for proc in _enumerate_processes():
        pid = int(proc.get("pid") or 0)
        ppid = int(proc.get("ppid") or 0)
        name = str(proc.get("name") or "").strip()
        exe_path = str(proc.get("exe_path") or "").strip()
        lower = name.lower()
        mem_mb = round(float(proc.get("memory_mb") or 0.0), 1)

        if not name or pid in protected_pids:
            continue

        if lower in PROTECTED_OS_AND_RUNTIME:
            if exe_path and lower in _WINDOWS_OS_SYSTEM_BINARIES:
                path_ok = _is_trusted_windows_system_path(exe_path)
                sig_ok = probe_authenticode_signed(exe_path)
                if (not path_ok) or (sig_ok is False):
                    entry = {
                        "pid": pid,
                        "ppid": ppid,
                        "name": name,
                        "exe_path": exe_path,
                        "memory_mb": mem_mb,
                        "category": "MASQUERADING_SYSTEM_BINARY",
                        "auto_stoppable": False,
                        "trusted_path": path_ok,
                        "authenticode_verified": sig_ok,
                        "reason": "Executable masquerading under protected OS name failed path or Authenticode check",
                    }
                    flagged.append(entry)
                    manual_required.append(entry)
                    untrusted_processes.append(entry)
            continue

        norm_exe = exe_path.replace("/", "\\").lower() if exe_path else ""
        in_writable_drop = bool(norm_exe and any(m in norm_exe for m in _SUSPICIOUS_WRITABLE_DIR_MARKERS))
        if exe_path and (in_writable_drop or lower in CAPTURE_OVERLAY_APPS or lower in REMOTE_SESSION_TOOLS):
            sig_ok = probe_authenticode_signed(exe_path)
            if in_writable_drop and sig_ok is False:
                entry = {
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "exe_path": exe_path,
                    "memory_mb": mem_mb,
                    "category": "UNSIGNED_WRITABLE_BINARY",
                    "auto_stoppable": False,
                    "authenticode_verified": False,
                    "reason": "Unsigned executable running from writable Temp/Downloads directory",
                }
                flagged.append(entry)
                manual_required.append(entry)
                unsigned_risk_processes.append(entry)
                continue

        entry: Optional[Dict[str, Any]] = None
        if lower in REMOTE_SESSION_TOOLS:
            entry = {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe_path": exe_path,
                "memory_mb": mem_mb,
                "category": "REMOTE_SESSION",
                "auto_stoppable": False,
                "reason": "Remote desktop / screen-sharing utility detected — close remote session before printing",
            }
            remote_tools.append(entry)
        elif lower in CAPTURE_OVERLAY_APPS:
            entry = {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe_path": exe_path,
                "memory_mb": mem_mb,
                "category": "CAPTURE_OVERLAY",
                "auto_stoppable": True,
                "reason": "Screen-capture or overlay utility detected",
            }
            capture_overlays.append(entry)
        elif lower in BROWSER_EXECUTABLES:
            if mem_mb >= HIGH_RAM_THRESHOLD_MB:
                entry = {
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "exe_path": exe_path,
                    "memory_mb": mem_mb,
                    "category": "HEAVY_APP",
                    "auto_stoppable": False,
                    "reason": f"High-RAM browser process ({mem_mb:.0f} MB) — close extra tabs via Task Manager if unneeded",
                }
        elif lower in HEAVY_BACKGROUND_APPS:
            entry = {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe_path": exe_path,
                "memory_mb": mem_mb,
                "category": "HEAVY_APP",
                "auto_stoppable": True,
                "reason": "Heavy background application in safe-close allowlist",
            }
        elif mem_mb >= HIGH_RAM_THRESHOLD_MB:
            entry = {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe_path": exe_path,
                "memory_mb": mem_mb,
                "category": "HEAVY_APP",
                "auto_stoppable": False,
                "reason": f"High-RAM background process ({mem_mb:.0f} MB) — close via Task Manager (Ctrl+Shift+Esc) if unneeded",
            }

        if entry is not None:
            flagged.append(entry)
            if entry["auto_stoppable"]:
                auto_stoppable.append(entry)
            else:
                manual_required.append(entry)

    if remote_session or remote_tools or untrusted_processes or unsigned_risk_processes:
        status = "BLOCK"
    elif capture_overlays or auto_stoppable or manual_required:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "flagged": flagged,
        "auto_stoppable": auto_stoppable,
        "manual_required": manual_required,
        "capture_overlays_detected": bool(capture_overlays),
        "remote_session_detected": bool(remote_session),
        "remote_tools_detected": remote_tools,
        "untrusted_processes": untrusted_processes,
        "unsigned_risk_processes": unsigned_risk_processes,
        "status": status,
    }


def _terminate_process_safely(pid: int) -> Tuple[bool, str]:
    """
    Terminates a non-protected PID gracefully, escalating to forced kill after 1.5s.
    Returns (True, "") on success, or (False, reason) on AccessDenied/failure.
    """
    if psutil is not None:
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
            return True, ""
        except psutil.NoSuchProcess:
            return True, ""
        except (psutil.AccessDenied, PermissionError) as err:
            return False, f"Access denied closing PID {pid} ({err}) — close via Task Manager (Ctrl+Shift+Esc)"
        except Exception as err:
            return False, f"Could not close PID {pid}: {err}"

    if os.name == "nt":
        try:
            res = subprocess.run(["taskkill", "/PID", str(pid), "/T"], capture_output=True, text=True, timeout=4, check=False)
            if res.returncode == 0:
                return True, ""
            res_f = subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"], capture_output=True, text=True, timeout=4, check=False)
            if res_f.returncode == 0:
                return True, ""
            err_msg = (res_f.stderr or res_f.stdout or "").strip()
            return False, f"Close via Task Manager (Ctrl+Shift+Esc): {err_msg or f'exit {res_f.returncode}'}"
        except Exception as err:
            return False, f"Close via Task Manager (Ctrl+Shift+Esc): {err}"

    return False, "Process termination unavailable outside Windows/psutil"


def stop_unnecessary_apps() -> Dict[str, Any]:
    """
    Safely stops only allowlisted auto_stoppable background apps & capture overlays.
    Never terminates protected OS, spooler, DB, SecureStamp runtime, browsers, or remote tools.
    Demotes AccessDenied failures to manual_required without crashing.
    """
    protected_pids = _get_protected_pids()
    scan = scan_background_apps()
    stopped: List[Dict[str, Any]] = []
    capture_overlays_killed: List[Dict[str, Any]] = []
    manual_required: List[Dict[str, Any]] = list(scan["manual_required"])
    freed_mb = 0.0

    for item in scan["auto_stoppable"]:
        pid = int(item.get("pid") or 0)
        lower = str(item.get("name") or "").strip().lower()
        if pid in protected_pids or lower in PROTECTED_OS_AND_RUNTIME or lower in BROWSER_EXECUTABLES or lower in REMOTE_SESSION_TOOLS:
            continue

        ok, fail_reason = _terminate_process_safely(pid)
        if ok:
            stopped.append(item)
            if item.get("category") == "CAPTURE_OVERLAY":
                capture_overlays_killed.append(item)
            freed_mb += float(item.get("memory_mb") or 0.0)
        else:
            demoted = dict(item)
            demoted["auto_stoppable"] = False
            demoted["reason"] = fail_reason or "Elevated permissions required — close via Task Manager (Ctrl+Shift+Esc)"
            manual_required.append(demoted)

    if stopped:
        time.sleep(0.15)

    ram_after = check_ram_availability()
    return {
        "stopped": stopped,
        "capture_overlays_killed": capture_overlays_killed,
        "manual_required": manual_required,
        "freed_mb": round(freed_mb, 1),
        "ram_after": ram_after,
    }


def _get_virtual_desktop_count() -> int:
    """Reads HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VirtualDesktops\\VirtualDesktopIDs."""
    if os.name != "nt":
        return 1
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\VirtualDesktops",
        ) as key:
            raw_bytes, _reg_type = winreg.QueryValueEx(key, "VirtualDesktopIDs")
            if isinstance(raw_bytes, (bytes, bytearray)) and len(raw_bytes) >= 16:
                return max(1, len(raw_bytes) // 16)
    except Exception:
        pass
    return 1


def _get_monitor_count() -> int:
    """Returns active physical display count via SM_CMONITORS (80)."""
    if os.name == "nt" and hasattr(ctypes, "windll"):
        try:
            cnt = int(ctypes.windll.user32.GetSystemMetrics(80))
            return max(1, cnt)
        except Exception:
            return 1
    return 1


def _scan_topmost_overlay_windows() -> List[Dict[str, Any]]:
    """
    Enumerates visible third-party top-level windows combining WS_EX_TOPMOST (0x8)
    and (WS_EX_LAYERED (0x80000) or WS_EX_TRANSPARENT (0x20)), excluding shell classes
    and SecureStamp's browser / runtime processes.
    """
    if os.name != "nt":
        return []
    try:
        import win32gui
        import win32con
        import win32process
    except ImportError:
        return []

    protected_pids = _get_protected_pids()
    pid_name_map = {int(p["pid"]): str(p["name"]).lower() for p in _enumerate_processes()}
    overlays: List[Dict[str, Any]] = []

    def _cb(hwnd: int, _extra: Any) -> bool:
        try:
            if not win32gui.IsWindowVisible(hwnd):
                return True
            ex_style = win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE)
            is_topmost = bool(ex_style & 0x00000008)
            is_layered_or_transparent = bool((ex_style & 0x00080000) or (ex_style & 0x00000020))
            if not (is_topmost and is_layered_or_transparent):
                return True

            cls_name = str(win32gui.GetClassName(hwnd) or "").strip()
            if cls_name in PROTECTED_SHELL_WINDOW_CLASSES:
                return True

            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            if pid in protected_pids:
                return True

            proc_name = pid_name_map.get(pid, "")
            title = str(win32gui.GetWindowText(hwnd) or "").strip()
            if proc_name in BROWSER_EXECUTABLES and ("securestamp" in title.lower() or not title):
                return True
            if not title:
                return True

            overlays.append({
                "pid": pid,
                "process": proc_name or "unknown",
                "title": title,
                "class_name": cls_name,
            })
        except Exception:
            pass
        return True

    try:
        win32gui.EnumWindows(_cb, None)
    except Exception:
        pass
    return overlays


def check_workspace_integrity() -> Dict[str, Any]:
    """
    Validates single Windows Virtual Desktop, absence of third-party floating overlays,
    absence of remote desktop sessions, and single-monitor warning state.
    """
    virtual_desktop_count = _get_virtual_desktop_count()
    monitor_count = _get_monitor_count()
    overlays = _scan_topmost_overlay_windows()
    remote_session = _is_remote_desktop_session()

    blocking_reasons: List[str] = []
    if virtual_desktop_count > 1:
        blocking_reasons.append(
            f"Multiple Windows Virtual Desktops detected ({virtual_desktop_count} active). "
            f"Press Win + Tab and close all secondary desktops before printing."
        )
    if overlays:
        titles = ", ".join(f"{o['title']} (PID {o['pid']})" for o in overlays[:4])
        blocking_reasons.append(f"Floating topmost overlay window(s) detected: {titles}")
    if remote_session:
        blocking_reasons.append("Active Remote Desktop (RDP) session detected — printing is blocked during remote viewing.")

    if blocking_reasons:
        status = "BLOCK"
        summary = " | ".join(blocking_reasons)
    elif monitor_count > 1:
        status = "WARN"
        summary = f"{monitor_count} monitors detected — confirm no secondary or mirrored display is capturing output."
    else:
        status = "PASS"
        summary = "Single Desktop • No Overlays • 1 Display Active"

    return {
        "virtual_desktop_count": virtual_desktop_count,
        "monitor_count": monitor_count,
        "overlay_windows": overlays,
        "remote_session": remote_session,
        "status": status,
        "summary": summary,
    }


def _probe_usb_printer_present(port_name: str, printer_name: str = "") -> Optional[bool]:
    """
    Queries Windows SetupAPI (GUID_DEVINTERFACE_USBPRINT + DIGCF_PRESENT) in <5ms to verify
    whether a USB printer is physically plugged in and powered on.
    Returns True/False for USB*/DOT4* ports on Windows, or None when not applicable.
    """
    port_up = str(port_name or "").strip().upper()
    if os.name != "nt":
        return None
    if not (port_up.startswith("USB") or port_up.startswith("DOT4")):
        return None
    try:
        import ctypes.wintypes as _wt
        import uuid as _uuid

        guid_bytes = (ctypes.c_byte * 16).from_buffer_copy(
            _uuid.UUID("{28d78fad-5a12-11d1-ae5b-0000f803a8c2}").bytes_le
        )
        setupapi = ctypes.windll.setupapi
        setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
        setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, _wt.DWORD, ctypes.c_void_p
        ]
        setupapi.SetupDiEnumDeviceInterfaces.restype = _wt.BOOL
        setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

        # DIGCF_PRESENT (0x02) | DIGCF_DEVICEINTERFACE (0x10)
        h_dev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid_bytes), None, None, 0x12)
        if not h_dev or h_dev == -1:
            return None

        class _SP_DEV_IF_DATA(ctypes.Structure):
            _fields_ = [
                ("cbSize", _wt.DWORD),
                ("ClassGuid", ctypes.c_byte * 16),
                ("Flags", _wt.DWORD),
                ("Reserved", ctypes.c_void_p),
            ]

        try:
            if_data = _SP_DEV_IF_DATA()
            if_data.cbSize = ctypes.sizeof(_SP_DEV_IF_DATA)
            present_count = 0
            while setupapi.SetupDiEnumDeviceInterfaces(
                h_dev, None, ctypes.byref(guid_bytes), present_count, ctypes.byref(if_data)
            ):
                present_count += 1
            return present_count > 0
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(h_dev)
    except Exception:
        return None


def _probe_network_printer_online(port_name: str) -> Optional[bool]:
    """Quick TCP reachability probe on 9100/631/515 if port_name specifies an IPv4 host."""
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", str(port_name or ""))
    if not m:
        return None
    ip = m.group(1)
    for port in (9100, 631, 515):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.35)
        try:
            if s.connect_ex((ip, port)) == 0:
                return True
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
    return False


def _query_win32_printer_info(printer_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Queries Windows Spooler level-2 printer info via win32print.
    Isolated helper so tests can deterministically inject bitmasks.
    """
    try:
        import win32print
    except ImportError:
        return {"available": False, "reason": "win32print unavailable"}

    target = (printer_name or "").strip()
    if not target:
        try:
            target = str(win32print.GetDefaultPrinter() or "").strip()
        except Exception:
            target = ""

    if not target or target.lower() in VIRTUAL_PRINTER_NAMES:
        try:
            flags = win32print.PRINTER_ENUM_LOCAL | win32print.PRINTER_ENUM_CONNECTIONS
            for p_info in win32print.EnumPrinters(flags, None, 2):
                cand = str(p_info.get("pPrinterName") or "").strip()
                if cand and cand.lower() not in VIRTUAL_PRINTER_NAMES:
                    target = cand
                    break
        except Exception:
            pass

    if not target or target.lower() in VIRTUAL_PRINTER_NAMES:
        return {"available": False, "no_physical_printer": True, "printer_name": target}

    h = None
    try:
        h = win32print.OpenPrinter(target)
        info = win32print.GetPrinter(h, 2)
        devmode = info.get("pDevMode")
        paper_size = int(getattr(devmode, "PaperSize", DMPAPER_A4) or DMPAPER_A4) if devmode is not None else DMPAPER_A4
        attributes = int(info.get("Attributes") or 0)
        port_name = str(info.get("pPortName") or "")
        color_capable = True
        duplex_capable = True
        try:
            # DC_COLORDEVICE = 32, DC_DUPLEX = 7
            color_capable = bool(win32print.DeviceCapabilities(target, port_name, 32) > 0)
        except Exception:
            pass
        try:
            duplex_capable = bool(win32print.DeviceCapabilities(target, port_name, 7) > 0)
        except Exception:
            pass
        return {
            "available": True,
            "printer_name": str(info.get("pPrinterName") or target),
            "port_name": port_name,
            "status_bitmask": int(info.get("Status") or 0),
            "c_jobs": int(info.get("cJobs") or 0),
            "paper_size": paper_size,
            "attributes": attributes,
            "keep_printed_jobs_enabled": bool(attributes & PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS),
            "work_offline": bool(attributes & PRINTER_ATTRIBUTE_WORK_OFFLINE),
            "usb_connected": _probe_usb_printer_present(port_name, str(info.get("pPrinterName") or target)),
            "network_online": _probe_network_printer_online(port_name),
            "direct_mode": bool(attributes & PRINTER_ATTRIBUTE_DIRECT),
            "color_capable": color_capable,
            "duplex_capable": duplex_capable,
        }
    except Exception as err:
        return {"available": False, "printer_name": target, "error": str(err)}
    finally:
        if h is not None:
            try:
                win32print.ClosePrinter(h)
            except Exception:
                pass


def _probe_snmp_toner_percent(port_name: str) -> Optional[int]:
    """
    Best-effort SNMPv1 GET on Printer-MIB prtMarkerSuppliesLevel (.1.3.6.1.2.1.43.11.1.1.9.1.1)
    only if port_name contains an IPv4 address. Returns percentage int or None within <= 0.35s.
    """
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", str(port_name or ""))
    if not m:
        return None
    ip = m.group(1)
    # Minimal SNMPv1 GetRequest for public / OID 1.3.6.1.2.1.43.11.1.1.9.1.1
    try:
        oid_bytes = bytes([0x06, 0x0C, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x2B, 0x0B, 0x01, 0x01, 0x09, 0x01, 0x01, 0x05, 0x00])
        varbind = bytes([0x30, len(oid_bytes)]) + oid_bytes
        varbind_list = bytes([0x30, len(varbind)]) + varbind
        pdu_body = bytes([0x02, 0x04, 0x10, 0x20, 0x30, 0x41, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]) + varbind_list
        pdu = bytes([0xA0, len(pdu_body)]) + pdu_body
        comm = b"\x04\x06public"
        ver = b"\x02\x01\x00"
        msg_body = ver + comm + pdu
        pkt = bytes([0x30, len(msg_body)]) + msg_body

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.35)
        try:
            sock.sendto(pkt, (ip, 161))
            data, _ = sock.recvfrom(1024)
            if len(data) >= 3 and data[-2] == 0x02:
                val = data[-1]
                if 0 <= val <= 100:
                    return int(val)
        finally:
            sock.close()
    except Exception:
        pass
    return None


def purge_printer_spooler(printer_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Zero-Spooler-Retention Purge: cancels/purges any leftover queued jobs in the Windows
    Print Spooler on startup, pre-print, or emergency abort so no half-spooled pages or
    .SPL files persist across power-cuts or reboots.
    """
    if os.name != "nt":
        return {"purged": True, "cancelled_jobs": 0, "printer_name": printer_name or "", "error": None}
    try:
        import win32print
    except ImportError:
        return {"purged": False, "cancelled_jobs": 0, "printer_name": printer_name or "", "error": "win32print unavailable"}

    targets: List[str] = []
    if printer_name and printer_name.strip():
        targets = [printer_name.strip()]
    else:
        try:
            default_p = str(win32print.GetDefaultPrinter() or "").strip()
            if default_p and default_p.lower() not in VIRTUAL_PRINTER_NAMES:
                targets.append(default_p)
        except Exception:
            pass
        try:
            flags = win32print.PRINTER_ENUM_LOCAL | win32print.PRINTER_ENUM_CONNECTIONS
            for p_info in win32print.EnumPrinters(flags, None, 2):
                nm = str(p_info.get("pPrinterName") or "").strip()
                if nm and nm.lower() not in VIRTUAL_PRINTER_NAMES and nm not in targets:
                    targets.append(nm)
        except Exception:
            pass

    cancelled_total = 0
    errors: List[str] = []
    purged_any = False

    for target in targets:
        h = None
        try:
            try:
                h = win32print.OpenPrinter(target, {"DesiredAccess": win32print.PRINTER_ALL_ACCESS})
            except Exception:
                h = win32print.OpenPrinter(target)

            try:
                jobs = win32print.EnumJobs(h, 0, -1, 1)
            except Exception:
                jobs = []

            for jb in jobs:
                jid = jb.get("JobId")
                if jid is not None:
                    try:
                        win32print.SetJob(h, int(jid), 0, None, PRINTER_CONTROL_CANCEL)
                        cancelled_total += 1
                    except Exception:
                        pass

            try:
                win32print.SetPrinter(h, 0, None, PRINTER_CONTROL_PURGE)
                purged_any = True
            except Exception as p_err:
                if jobs and cancelled_total == 0:
                    errors.append(f"{target}: {p_err}")
                else:
                    purged_any = True
        except Exception as open_err:
            errors.append(f"{target}: {open_err}")
        finally:
            if h is not None:
                try:
                    win32print.ClosePrinter(h)
                except Exception:
                    pass

    return {
        "purged": purged_any or (len(errors) == 0),
        "cancelled_jobs": cancelled_total,
        "printer_name": targets[0] if len(targets) == 1 else ", ".join(targets),
        "error": "; ".join(errors) if errors else None,
    }


def classify_printer_transport(
    printer_name: str,
    port_name: str,
    *,
    is_shared: bool = False,
) -> Dict[str, Any]:
    """Classify physical printer transport channel and shared-queue risk (Section 3)."""
    pn = str(printer_name or "").strip()
    pt = str(port_name or "").strip()
    pt_lower = pt.lower()
    pn_lower = pn.lower()
    shared_queue = bool(is_shared or pt.startswith("\\\\") or pn_lower.startswith("\\\\"))

    if shared_queue:
        t_type = "SHARED_QUEUE"
    elif "usb" in pt_lower or pt_lower.startswith("usb"):
        t_type = "USB"
    elif pt_lower.startswith("https://") or ":631" in pt_lower or "ipps" in pt_lower:
        t_type = "IPPS"
    elif pt_lower.startswith("http://") or "ipp" in pt_lower:
        t_type = "IPP"
    elif pt_lower.startswith("ip_") or re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", pt):
        t_type = "TCP_9100"
    elif pt_lower.startswith("wsd-") or pt_lower.startswith("cnmf") or pt_lower.startswith("hp"):
        t_type = "TCP_9100"
    elif pt:
        t_type = "LOCAL_PORT"
    else:
        t_type = "UNKNOWN"

    return {
        "transport_type": t_type,
        "port_name": pt,
        "is_shared_queue": shared_queue,
        "requires_coe_approval": shared_queue,
        "recommendation": (
            "Shared Windows queues retain server-side spool copies; block or obtain explicit COE approval."
            if shared_queue
            else ("Direct USB cable recommended." if t_type == "USB" else "Use isolated exam VLAN and IPPS where supported.")
        ),
    }


def check_printer_hardware(
    printer_name: Optional[str] = None,
    required_sheets: int = 1,
    expected_paper_size: str = "A4",
    allow_shared_queue: bool = False,
) -> Dict[str, Any]:
    """
    Inspects Windows Spooler bitmasks, Zero-Spooler-Retention Attributes
    (PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS / DIRECT), job queue, COE paper size alignment,
    paper/tray status, and cartridge/toner status.
    """
    req_sheets = max(1, int(required_sheets or 1))
    exp_paper_label, exp_devmode_size = _expected_paper_to_devmode(expected_paper_size)
    p_info = _query_win32_printer_info(printer_name)

    if not p_info.get("available"):
        if p_info.get("no_physical_printer"):
            spooler_res = {
                "status": "WARN",
                "summary": "No physical printer connected (Preview-only permitted; connect a printer before physical dispatch)",
                "printer_name": "",
                "c_jobs": 0,
                "spooler_queue_count": 0,
                "keep_printed_jobs_enabled": False,
                "keep_printed_jobs_disabled": True,
                "direct_mode": False,
                "paper_size_ok": True,
                "expected_paper_size": exp_paper_label,
                "no_physical_printer": True,
            }
            paper_res = {
                "status": "CONFIRM_NEEDED",
                "mode": "HYBRID_CONFIRM",
                "summary": f"Driver Online — Confirm at least {req_sheets} {exp_paper_label} sheets loaded",
            }
            toner_res = {
                "status": "CONFIRM_NEEDED",
                "mode": "HYBRID_CONFIRM",
                "summary": "Confirm black toner / ink cartridge level before physical print",
            }
        else:
            err_detail = p_info.get("error") or p_info.get("reason") or "Printer offline or unreachable"
            spooler_res = {
                "status": "BLOCK",
                "summary": f"Printer probe failed ({p_info.get('printer_name') or 'Unknown'}): {err_detail}",
                "printer_name": p_info.get("printer_name") or "",
                "c_jobs": 0,
                "spooler_queue_count": 0,
                "keep_printed_jobs_enabled": False,
                "keep_printed_jobs_disabled": True,
                "direct_mode": False,
                "paper_size_ok": False,
                "expected_paper_size": exp_paper_label,
            }
            paper_res = {
                "status": "CONFIRM_NEEDED",
                "mode": "HYBRID_CONFIRM",
                "summary": f"Confirm at least {req_sheets} {exp_paper_label} sheets loaded",
            }
            toner_res = {
                "status": "CONFIRM_NEEDED",
                "mode": "HYBRID_CONFIRM",
                "summary": "Confirm toner / ink cartridge status",
            }
        return {"spooler": spooler_res, "paper": paper_res, "toner": toner_res, "raw": p_info}

    bits = int(p_info.get("status_bitmask") or 0)
    c_jobs = int(p_info.get("c_jobs") or 0)
    paper_size = int(p_info.get("paper_size") or exp_devmode_size)
    attributes = int(p_info.get("attributes") or 0)
    keep_printed_jobs_enabled = bool(p_info.get("keep_printed_jobs_enabled", bool(attributes & PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS)))
    work_offline = bool(p_info.get("work_offline", bool(attributes & PRINTER_ATTRIBUTE_WORK_OFFLINE)))
    usb_connected = p_info.get("usb_connected")
    network_online = p_info.get("network_online")
    direct_mode = bool(p_info.get("direct_mode", bool(attributes & PRINTER_ATTRIBUTE_DIRECT)))
    p_name = str(p_info.get("printer_name") or printer_name or "Default Printer")
    port_name_str = str(p_info.get("port_name") or "")
    transport_info = classify_printer_transport(
        p_name,
        port_name_str,
        is_shared=bool(attributes & 0x00000008),  # PRINTER_ATTRIBUTE_SHARED
    )

    # Attempt safe automatic remediation if PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS is set
    if keep_printed_jobs_enabled and os.name == "nt":
        try:
            import win32print
            h_attr = win32print.OpenPrinter(p_name, {"DesiredAccess": win32print.PRINTER_ALL_ACCESS})
            try:
                p_lvl2 = win32print.GetPrinter(h_attr, 2)
                new_attrs = int(p_lvl2.get("Attributes") or 0) & ~PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS
                p_lvl2["Attributes"] = new_attrs
                win32print.SetPrinter(h_attr, 2, p_lvl2, 0)
                keep_printed_jobs_enabled = False
            finally:
                win32print.ClosePrinter(h_attr)
        except Exception:
            pass

    # 1. Spooler, Zero-Spooler-Retention & COE Paper Size Check
    spooler_block_flags = [
        label for mask, label in (
            (PRINTER_STATUS_OFFLINE, "OFFLINE"),
            (PRINTER_STATUS_PAUSED, "PAUSED"),
            (PRINTER_STATUS_ERROR, "ERROR"),
            (PRINTER_STATUS_DOOR_OPEN, "DOOR_OPEN"),
            (PRINTER_STATUS_USER_INTERVENTION, "USER_INTERVENTION"),
            (PRINTER_STATUS_NOT_AVAILABLE, "NOT_AVAILABLE"),
        ) if bits & mask
    ]
    if work_offline:
        spooler_block_flags.append("WORK_OFFLINE")
    if usb_connected is False:
        spooler_block_flags.append("USB_DISCONNECTED")
    if network_online is False:
        spooler_block_flags.append("NETWORK_UNREACHABLE")
    if keep_printed_jobs_enabled:
        spooler_block_flags.append("KEEP_PRINTED_JOBS_ENABLED")
    if transport_info["requires_coe_approval"] and not allow_shared_queue:
        spooler_block_flags.append("SHARED_QUEUE_REQUIRES_COE_APPROVAL")
    paper_size_ok = paper_size == exp_devmode_size

    if spooler_block_flags:
        hint_parts: List[str] = []
        if usb_connected is False:
            hint_parts.append("Physical USB printer is unplugged or powered off — connect USB cable & turn printer ON.")
        if work_offline:
            hint_parts.append("Windows 'Use Printer Offline' is enabled.")
        if network_online is False:
            hint_parts.append("Network printer IP unreachable.")
        if keep_printed_jobs_enabled:
            hint_parts.append("Disable 'Keep printed documents' in Printer Properties -> Advanced to prevent .SPL disk retention.")
        extra_hint = (" — " + " ".join(hint_parts)) if hint_parts else ""
        spooler_res = {
            "status": "BLOCK",
            "summary": f"{p_name}: Blocked ({', '.join(spooler_block_flags)}){extra_hint}",
            "printer_name": p_name,
            "c_jobs": c_jobs,
            "spooler_queue_count": c_jobs,
            "keep_printed_jobs_enabled": keep_printed_jobs_enabled,
            "keep_printed_jobs_disabled": not keep_printed_jobs_enabled,
            "direct_mode": direct_mode,
            "paper_size_ok": paper_size_ok,
            "expected_paper_size": exp_paper_label,
            "flags": spooler_block_flags,
        }
    elif c_jobs > 0 or not paper_size_ok:
        warns = []
        if c_jobs > 0:
            warns.append(f"{c_jobs} Stale Queued Job(s)")
        if not paper_size_ok:
            warns.append(f"Driver PaperSize={paper_size} (COE Locked={exp_paper_label})")
        spooler_res = {
            "status": "WARN",
            "summary": f"{p_name}: Online • {' • '.join(warns)}",
            "printer_name": p_name,
            "c_jobs": c_jobs,
            "spooler_queue_count": c_jobs,
            "keep_printed_jobs_enabled": False,
            "keep_printed_jobs_disabled": True,
            "direct_mode": direct_mode,
            "paper_size_ok": paper_size_ok,
            "expected_paper_size": exp_paper_label,
        }
    else:
        spooler_res = {
            "status": "PASS",
            "summary": f"{p_name}: Online • Zero-Retention Verified • 0 Queued Jobs • {exp_paper_label} Configured",
            "printer_name": p_name,
            "c_jobs": 0,
            "spooler_queue_count": 0,
            "keep_printed_jobs_enabled": False,
            "keep_printed_jobs_disabled": True,
            "direct_mode": direct_mode,
            "paper_size_ok": True,
            "expected_paper_size": exp_paper_label,
        }

    # 2. Paper & Tray Status
    paper_block_flags = [
        label for mask, label in (
            (PRINTER_STATUS_PAPER_OUT, "PAPER_OUT"),
            (PRINTER_STATUS_PAPER_JAM, "PAPER_JAM"),
            (PRINTER_STATUS_PAPER_PROBLEM, "PAPER_PROBLEM"),
        ) if bits & mask
    ]
    if paper_block_flags:
        paper_res = {
            "status": "BLOCK",
            "mode": "AUTO",
            "summary": f"Paper tray fault: {', '.join(paper_block_flags)}",
            "flags": paper_block_flags,
        }
    else:
        paper_res = {
            "status": "CONFIRM_NEEDED",
            "mode": "HYBRID_CONFIRM",
            "summary": f"Driver Online — Confirm at least {req_sheets} {exp_paper_label} sheets loaded",
        }

    # 3. Cartridge / Toner Status
    if bits & PRINTER_STATUS_NO_TONER:
        toner_res = {
            "status": "BLOCK",
            "mode": "AUTO",
            "summary": "NO_TONER reported by printer spooler — replace cartridge before printing",
        }
    elif bits & PRINTER_STATUS_TONER_LOW:
        toner_res = {
            "status": "WARN",
            "mode": "HYBRID_CONFIRM",
            "summary": "TONER_LOW reported by printer spooler — confirm sufficient ink for full batch",
        }
    else:
        snmp_pct = _probe_snmp_toner_percent(str(p_info.get("port_name") or ""))
        if snmp_pct is not None:
            toner_res = {
                "status": "WARN" if snmp_pct <= 15 else "PASS",
                "mode": "HYBRID_CONFIRM" if snmp_pct <= 15 else "AUTO",
                "summary": f"Network SNMP Toner Level: {snmp_pct}%",
                "toner_pct": snmp_pct,
            }
        else:
            toner_res = {
                "status": "CONFIRM_NEEDED",
                "mode": "HYBRID_CONFIRM",
                "summary": "Confirm black toner / ink cartridge level before printing",
            }

    return {"spooler": spooler_res, "paper": paper_res, "toner": toner_res, "transport": transport_info, "raw": p_info}


def check_station_clock_sync(
    server_time_payload: Optional[Dict[str, Any]],
    *,
    signing_key: str = "",
    public_key_b64: str = "",
    expected_nonce: Optional[str] = None,
    tolerance_seconds: Optional[int] = None,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Verify station system clock against an Ed25519-signed server timestamp within tolerance."""
    import job_spec as _job_spec_mod
    import security_config as _sec_cfg

    tol = _sec_cfg.get_clock_skew_tolerance_seconds() if tolerance_seconds is None else int(tolerance_seconds)
    if not isinstance(server_time_payload, dict) or not server_time_payload:
        return {
            "status": "BLOCK",
            "tolerance_seconds": tol,
            "skew_seconds": None,
            "summary": "Signed server timestamp missing; cannot verify station clock.",
        }
    try:
        verified = _job_spec_mod.verify_server_timestamp(
            server_time_payload,
            signing_key=signing_key,
            public_key_b64=public_key_b64,
            expected_nonce=expected_nonce,
            tolerance_seconds=tol,
            now_utc=now_utc,
        )
        return {
            "status": "PASS",
            "tolerance_seconds": verified["tolerance_seconds"],
            "skew_seconds": verified["skew_seconds"],
            "server_time_utc": verified["server_time_utc"],
            "summary": f"Clock synced within +/-{verified['tolerance_seconds']}s (skew={verified['skew_seconds']}s)",
        }
    except Exception as exc:
        return {
            "status": "BLOCK",
            "tolerance_seconds": tol,
            "skew_seconds": None,
            "summary": f"Clock sync blocked: {exc}",
        }


def evaluate_station_readiness(
    printer_name: Optional[str] = None,
    required_sheets: int = 1,
    expected_paper_size: str = "A4",
    auto_clean_ram: bool = False,
    allow_shared_queue: bool = False,
    server_time_payload: Optional[Dict[str, Any]] = None,
    clock_signing_key: str = "",
    clock_public_key_b64: str = "",
    clock_expected_nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs the complete 6-item Print Operator workstation readiness & security checklist.
    Automatically triggers safe background app stopping if auto_clean_ram=True OR
    RAM < 1536 MB OR screen-capture/overlay apps are detected.
    """
    req_sheets = max(1, int(required_sheets or 1))
    exp_paper_label, _exp_devmode_size = _expected_paper_to_devmode(expected_paper_size)
    initial_ram = check_ram_availability()
    initial_bg = scan_background_apps()
    stopped_apps: List[Dict[str, Any]] = []
    capture_overlays_killed: List[Dict[str, Any]] = []
    freed_mb = 0.0

    should_auto_clean = bool(
        auto_clean_ram
        or initial_ram["available_mb"] < RAM_PASS_MIN_MB
        or initial_bg["capture_overlays_detected"]
        or bool(initial_bg["auto_stoppable"])
    )
    if should_auto_clean and initial_bg["auto_stoppable"]:
        stop_res = stop_unnecessary_apps()
        stopped_apps = stop_res["stopped"]
        capture_overlays_killed = stop_res.get("capture_overlays_killed", [])
        freed_mb = stop_res["freed_mb"]
        ram_info = stop_res["ram_after"]
        bg_scan = scan_background_apps()
    else:
        ram_info = initial_ram
        bg_scan = initial_bg

    workspace_info = check_workspace_integrity()
    printer_hw = check_printer_hardware(
        printer_name=printer_name,
        required_sheets=req_sheets,
        expected_paper_size=exp_paper_label,
        allow_shared_queue=allow_shared_queue,
    )
    clock_info = check_station_clock_sync(
        server_time_payload,
        signing_key=clock_signing_key,
        public_key_b64=clock_public_key_b64,
        expected_nonce=clock_expected_nonce,
    )
    from station_agent import secret_loader as _secret_loader
    secrets_info = _secret_loader.check_station_secret_hygiene()

    bg_notes: List[str] = []
    if stopped_apps:
        bg_notes.append(f"Auto-stopped {len(stopped_apps)} app(s) (+{freed_mb:.0f} MB)")
    if bg_scan["manual_required"]:
        bg_notes.append(f"{len(bg_scan['manual_required'])} process(es) require manual check")
    if bg_scan["remote_session_detected"] or bg_scan["remote_tools_detected"]:
        bg_notes.append("Remote session tool active (BLOCKED)")
    if bg_scan.get("untrusted_processes") or bg_scan.get("unsigned_risk_processes"):
        bg_notes.append("Unsigned or untrusted-path executable detected (BLOCKED)")
    bg_summary = " • ".join(bg_notes) if bg_notes else "Clean — No capture overlays or heavy background apps"

    checks = [
        {
            "id": "ram",
            "label": "Available RAM",
            "status": ram_info["status"],
            "mode": "AUTO",
            "summary": ram_info["message"],
            "details": ram_info,
        },
        {
            "id": "background_apps",
            "label": "Background Apps & Capture/Overlay Tools",
            "status": bg_scan["status"],
            "mode": "AUTO",
            "summary": bg_summary,
            "details": {
                "stopped_count": len(stopped_apps),
                "manual_required_count": len(bg_scan["manual_required"]),
                "capture_overlays_detected": bg_scan["capture_overlays_detected"],
                "remote_tools_detected": bg_scan["remote_tools_detected"],
                "untrusted_processes": bg_scan.get("untrusted_processes", []),
                "unsigned_risk_processes": bg_scan.get("unsigned_risk_processes", []),
            },
        },
        {
            "id": "workspace",
            "label": "Workspace Lockdown (Single Desktop & Zero Overlays)",
            "status": workspace_info["status"],
            "mode": "HYBRID_CONFIRM" if workspace_info["status"] == "WARN" else "AUTO",
            "summary": workspace_info["summary"],
            "details": workspace_info,
        },
        {
            "id": "printer_spooler",
            "label": "Printer & Spooler Status",
            "status": printer_hw["spooler"]["status"],
            "mode": "AUTO",
            "summary": printer_hw["spooler"]["summary"],
            "details": printer_hw["spooler"],
        },
        {
            "id": "paper_tray",
            "label": f"Paper Tray ({req_sheets} {exp_paper_label} Sheets Needed)",
            "status": printer_hw["paper"]["status"],
            "mode": printer_hw["paper"].get("mode", "HYBRID_CONFIRM"),
            "summary": printer_hw["paper"]["summary"],
            "details": printer_hw["paper"],
        },
        {
            "id": "toner_cartridge",
            "label": "Cartridge / Toner Level",
            "status": printer_hw["toner"]["status"],
            "mode": printer_hw["toner"].get("mode", "HYBRID_CONFIRM"),
            "summary": printer_hw["toner"]["summary"],
            "details": printer_hw["toner"],
        },
        {
            "id": "clock_sync",
            "label": "Signed Server Clock Synchronization",
            "status": clock_info["status"],
            "mode": "AUTO",
            "summary": clock_info["summary"],
            "details": clock_info,
        },
        {
            "id": "station_secrets",
            "label": "Station Secret Custody Hygiene",
            "status": secrets_info["status"],
            "mode": "AUTO",
            "summary": secrets_info["summary"],
            "details": secrets_info,
        },
    ]

    has_block = any(c["status"] == "BLOCK" for c in checks)
    requires_confirm = any(c["status"] in ("CONFIRM_NEEDED", "WARN") for c in checks)

    return {
        "overall_ready": not has_block,
        "requires_operator_confirm": requires_confirm,
        "enforcement_disclaimer": (
            "Enforced by station readiness gate: remote sessions, masquerading OS binaries, "
            "and unsigned Temp/Downloads binaries block overall_ready; advisory-only against "
            "a local OS administrator who controls the endpoint."
        ),
        "checks": checks,
        "background_apps": {
            "stopped": stopped_apps,
            "capture_overlays_killed": capture_overlays_killed,
            "manual_required": bg_scan["manual_required"],
            "freed_mb": freed_mb,
        },
        "workspace": workspace_info,
        "ram": ram_info,
        "printer": printer_hw,
    }
