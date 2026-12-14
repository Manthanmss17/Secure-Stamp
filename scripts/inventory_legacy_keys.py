"""
Read-only scanner for retired legacy key files & USB artifacts (P3.e).
Reports file path, byte size, UTC modified time, and SHA-256 digest only.
Never modifies or deletes files and never prints file contents.
Exits 0 if clean, 1 if any legacy artifact is detected, 2 on invalid CLI usage.
"""

import argparse
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

LEGACY_FILENAMES = frozenset({
    "secret_key.json",
    "usb_hardware.key",
    "station_public.key",
    "print_job.json",
    "key_metadata.json",
})
LEGACY_DIRNAMES = frozenset({"keys"})


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _record_file(path: Path, reason: str) -> Dict[str, Any]:
    st = path.stat()
    mtime_utc = datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat()
    return {
        "path": str(path.resolve()),
        "reason": reason,
        "size_bytes": int(st.st_size),
        "modified_utc": mtime_utc,
        "sha256": _sha256_file(path),
    }


def scan_paths(paths: List[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for raw_target in paths:
        target = Path(raw_target)
        if not target.exists():
            continue
        if target.is_file():
            if target.name in LEGACY_FILENAMES:
                rec = _record_file(target, f"legacy_filename:{target.name}")
                if rec["path"] not in seen:
                    seen.add(rec["path"])
                    findings.append(rec)
            continue

        for root_str, dirnames, filenames in os.walk(target, followlinks=False):
            root_path = Path(root_str)
            in_legacy_keys_dir = any(part.lower() in LEGACY_DIRNAMES for part in root_path.parts)
            for fname in sorted(filenames):
                fpath = root_path / fname
                if fname in LEGACY_FILENAMES or in_legacy_keys_dir:
                    reason = (
                        f"legacy_filename:{fname}"
                        if fname in LEGACY_FILENAMES
                        else "inside_keys_directory"
                    )
                    rec = _record_file(fpath, reason)
                    if rec["path"] not in seen:
                        seen.add(rec["path"])
                        findings.append(rec)
            # Keep deterministic ordering
            dirnames.sort()
    findings.sort(key=lambda item: item["path"])
    return findings


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only legacy key & USB artifact inventory scanner")
    ap.add_argument("paths", nargs="+", help="Files, directories, or drive roots to scan read-only")
    ap.add_argument("--json", action="store_true", help="Output structured JSON")
    args = ap.parse_args(argv)

    findings = scan_paths(args.paths)
    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    else:
        if not findings:
            print("[INVENTORY CLEAN] Zero legacy key or USB artifacts found.")
        else:
            print(f"[INVENTORY ALERT] Found {len(findings)} legacy artifact(s):")
            for item in findings:
                print(
                    f" - {item['path']} | size={item['size_bytes']}B | "
                    f"mtime={item['modified_utc']} | sha256={item['sha256']} ({item['reason']})"
                )
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
