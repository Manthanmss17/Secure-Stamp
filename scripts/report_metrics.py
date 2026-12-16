#!/usr/bin/env python3
"""
Regenerate canonical SecureStamp repository metrics from live code/files and
fail CI when documentation drifts out of sync (F8).

Usage:
    python scripts/report_metrics.py           # Print Markdown metrics block
    python scripts/report_metrics.py --json    # Print JSON metrics
    python scripts/report_metrics.py --check   # Verify docs quote exact output
    python scripts/report_metrics.py --run-tests --json  # Also execute unittest suite
"""

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BEGIN_MARKER = "<!-- BEGIN:report_metrics -->"
END_MARKER = "<!-- END:report_metrics -->"

TARGET_DOCS = (
    ROOT / "docs" / "AUDIT_REPORT.md",
    ROOT / "docs" / "ARCHITECTURE.md",
    ROOT / "docs" / "VERIFICATION_REPORT.md",
)

# Stale numbers / superseded claims forbidden in active docs
FORBIDDEN_STALE_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"\b131/131\b", "stale 131/131 route count"),
    (r"\bcloud=121\b", "stale cloud=121 route count"),
    (r"\b121\b(?=\s+cloud routes)", "stale 121 cloud routes claim"),
    (r"\b80/80\b", "stale 80/80 test count"),
    (r"<=\s*1,232\b", "stale <= 1,232 line ceiling"),
    (r"database\.py`\s*\(`81`", "stale database.py (81) line count"),
    (r"users_db\.py`\s*\(`1,047`\)", "stale users_db.py (1,047) line count"),
    (r"jobs_blueprints_db\.py`\s*\(`1,232`\)", "stale jobs_blueprints_db.py (1,232) line count"),
)


def _iter_tests(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_tests(item)
        else:
            yield item


def _count_discovered_and_gated_skips() -> Tuple[int, int, Dict[str, int]]:
    """
    Discover all unittest cases under tests/ without spawning recursive execution,
    and count env-gated skips under default offline environment.
    """
    old_env = {
        k: os.environ.get(k)
        for k in ("DATABASE_URL", "SECURESTAMP_CONTAINER_IMAGE", "SECURESTAMP_TEST_NGINX")
    }
    try:
        # Simulate default offline CI environment cleanly
        for k in old_env:
            os.environ.pop(k, None)
        suite = unittest.TestLoader().discover(str(ROOT / "tests"))
        cases = list(_iter_tests(suite))
    finally:
        for k, v in old_env.items():
            if v is not None:
                os.environ[k] = v

    total = len(cases)
    skip_breakdown = {
        "live_postgres_DATABASE_URL": 0,
        "live_container_SECURESTAMP_CONTAINER_IMAGE": 0,
        "live_nginx_SECURESTAMP_TEST_NGINX": 0,
    }

    # Inspect class/method skip decorators & method AST for env-gated skips (independent of caller env)
    seen_files: Dict[str, Tuple[str, ast.Module]] = {}
    for tc in cases:
        cls = tc.__class__
        method_name = getattr(tc, "_testMethodName", "")
        mod = sys.modules.get(cls.__module__)
        mod_file = getattr(mod, "__file__", None)
        if not mod_file or not method_name:
            continue
        if mod_file not in seen_files:
            raw_src = Path(mod_file).read_text(encoding="utf-8")
            seen_files[mod_file] = (raw_src, ast.parse(raw_src, filename=mod_file))
        raw_src, tree = seen_files[mod_file]
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == cls.__name__:
                cls_decs = "\n".join(ast.get_source_segment(raw_src, d) or "" for d in node.decorator_list)
                if "skipUnless" in cls_decs or "skipIf" in cls_decs:
                    if "DATABASE_URL" in cls_decs:
                        skip_breakdown["live_postgres_DATABASE_URL"] += 1
                    elif "SECURESTAMP_TEST_NGINX" in cls_decs:
                        skip_breakdown["live_nginx_SECURESTAMP_TEST_NGINX"] += 1
                    elif "SECURESTAMP_CONTAINER_IMAGE" in cls_decs:
                        skip_breakdown["live_container_SECURESTAMP_CONTAINER_IMAGE"] += 1
                    break
                for fn in node.body:
                    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name == method_name:
                        fn_decs = "\n".join(ast.get_source_segment(raw_src, d) or "" for d in fn.decorator_list)
                        src_seg = (ast.get_source_segment(raw_src, fn) or "") + "\n" + fn_decs
                        if "self.skipTest" in src_seg or "skipUnless" in fn_decs or "skipIf" in fn_decs:
                            if "SECURESTAMP_CONTAINER_IMAGE" in src_seg:
                                skip_breakdown["live_container_SECURESTAMP_CONTAINER_IMAGE"] += 1
                            elif "SECURESTAMP_TEST_NGINX" in src_seg:
                                skip_breakdown["live_nginx_SECURESTAMP_TEST_NGINX"] += 1
                            elif "DATABASE_URL" in src_seg:
                                skip_breakdown["live_postgres_DATABASE_URL"] += 1
                        break

    skips_total = sum(skip_breakdown.values())
    return total, skips_total, skip_breakdown


def _count_lines(rel_path: str) -> int:
    return len((ROOT / rel_path).read_text(encoding="utf-8").splitlines())


def collect_metrics(*, run_tests: bool = False) -> Dict[str, Any]:
    import backend.app.main as backend_main
    import scripts.verify_route_auth as vra
    import station_agent.api as station_api

    cloud_routes = list(vra._iter_api_routes(backend_main.app.routes))
    station_routes = list(vra._iter_api_routes(station_api.station_app.routes))

    discovered_tests, gated_skips, skip_breakdown = _count_discovered_and_gated_skips()
    runtime_test_result = None
    if run_tests:
        env = dict(os.environ)
        env.pop("DATABASE_URL", None)
        env.pop("SECURESTAMP_CONTAINER_IMAGE", None)
        env.pop("SECURESTAMP_TEST_NGINX", None)
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        out = proc.stdout + "\n" + proc.stderr
        m_ran = re.search(r"Ran (\d+) tests?", out)
        m_skip = re.search(r"skipped=(\d+)", out)
        runtime_test_result = {
            "returncode": proc.returncode,
            "ran": int(m_ran.group(1)) if m_ran else None,
            "skipped": int(m_skip.group(1)) if m_skip else 0,
        }

    req_lines = [
        ln.strip()
        for ln in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    req_pinned = sum("==" in ln for ln in req_lines)

    lock_lines = (ROOT / "requirements.lock.txt").read_text(encoding="utf-8").splitlines()
    lock_pkgs = sum(1 for ln in lock_lines if ln.strip() and not ln.strip().startswith("#") and "==" in ln)
    lock_hashes = sum(1 for ln in lock_lines if "--hash=sha256:" in ln)

    pkg_lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    pkg_entries = [v for k, v in (pkg_lock.get("packages") or {}).items() if k]
    pkg_integrity = sum(1 for v in pkg_entries if v.get("integrity"))

    all_py: List[Tuple[int, str]] = []
    backend_py: List[Tuple[int, str]] = []
    excluded_parts = {".venv", "tests", "scripts", "node_modules", "__pycache__", ".git"}
    for p in ROOT.rglob("*.py"):
        if any(part in excluded_parts for part in p.parts):
            continue
        rel = p.relative_to(ROOT).as_posix()
        # Exclude legacy root test files from production runtime module sizing
        if "/" not in rel and rel.startswith("test_"):
            continue
        nlines = len(p.read_text(encoding="utf-8").splitlines())
        all_py.append((nlines, rel))
        if rel.startswith("backend/"):
            backend_py.append((nlines, rel))

    all_py.sort(reverse=True)
    backend_py.sort(reverse=True)

    return {
        "routes": {
            "total": len(cloud_routes) + len(station_routes),
            "cloud": len(cloud_routes),
            "station": len(station_routes),
        },
        "tests": {
            "discovered_total": discovered_tests,
            "offline_executed": discovered_tests - gated_skips,
            "offline_gated_skips": gated_skips,
            "skip_breakdown": skip_breakdown,
            "runtime_result": runtime_test_result,
        },
        "dependencies": {
            "requirements_txt_pinned": req_pinned,
            "requirements_txt_total": len(req_lines),
            "requirements_lock_packages": lock_pkgs,
            "requirements_lock_sha256_hashes": lock_hashes,
            "frontend_lock_packages_with_integrity": pkg_integrity,
            "frontend_lock_packages_total": len(pkg_entries),
        },
        "largest_runtime_modules": [{"path": rel, "lines": n} for n, rel in all_py[:6]],
        "largest_backend_modules": [{"path": rel, "lines": n} for n, rel in backend_py[:6]],
        "key_files": {
            "server.py": _count_lines("server.py"),
            "backend/app/main.py": _count_lines("backend/app/main.py"),
            "backend/app/core/database.py": _count_lines("backend/app/core/database.py"),
            "backend/app/core/auth.py": _count_lines("backend/app/core/auth.py"),
            "backend/app/repositories/users_db.py": _count_lines("backend/app/repositories/users_db.py"),
            "backend/app/repositories/jobs_blueprints_db.py": _count_lines("backend/app/repositories/jobs_blueprints_db.py"),
            "backend/app/api/v1/coe.py": _count_lines("backend/app/api/v1/coe.py"),
            "backend/app/api/v1/institute_admin.py": _count_lines("backend/app/api/v1/institute_admin.py"),
            "station_agent/api.py": _count_lines("station_agent/api.py"),
            "frontend/src/App.jsx": _count_lines("frontend/src/App.jsx"),
        },
    }


def format_markdown_block(metrics: Dict[str, Any]) -> str:
    r = metrics["routes"]
    t = metrics["tests"]
    sb = t["skip_breakdown"]
    d = metrics["dependencies"]
    top_all = ", ".join(f"`{m['path']}` ({m['lines']})" for m in metrics["largest_runtime_modules"][:5])
    top_be = ", ".join(f"`{m['path']}` ({m['lines']})" for m in metrics["largest_backend_modules"][:5])
    max_be = metrics["largest_backend_modules"][0]
    lines = [
        BEGIN_MARKER,
        f"- **Generated Metrics (`scripts/report_metrics.py`):**",
        f"  - **Routes (`verify_route_auth.py`):** `{r['total']}` total (`cloud={r['cloud']}`, `station={r['station']}`).",
        (
            f"  - **Offline Test Suite (`tests/`):** `{t['discovered_total']}` discovered "
            f"(`{t['offline_executed']}` executed offline, `{t['offline_gated_skips']}` env-gated skips: "
            f"{sb['live_postgres_DATABASE_URL']} Postgres `DATABASE_URL`, "
            f"{sb['live_container_SECURESTAMP_CONTAINER_IMAGE']} Docker `SECURESTAMP_CONTAINER_IMAGE`, "
            f"{sb['live_nginx_SECURESTAMP_TEST_NGINX']} Nginx `SECURESTAMP_TEST_NGINX`)."
        ),
        (
            f"  - **Dependencies & Lockfiles:** `requirements.txt` `{d['requirements_txt_pinned']}/{d['requirements_txt_total']}` pinned (`==`); "
            f"`requirements.lock.txt` `{d['requirements_lock_packages']}` packages / `{d['requirements_lock_sha256_hashes']}` `--hash=sha256:` entries; "
            f"`frontend/package-lock.json` `{d['frontend_lock_packages_with_integrity']}/{d['frontend_lock_packages_total']}` packages with `integrity`."
        ),
        f"  - **Largest Runtime Modules (LOC):** {top_all}.",
        f"  - **Largest `backend/` Modules (LOC):** max `{max_be['path']}` (`{max_be['lines']}` lines); top 5: {top_be}.",
        END_MARKER,
    ]
    return "\n".join(lines)


def check_docs_sync(metrics: Dict[str, Any]) -> List[str]:
    expected_block = format_markdown_block(metrics)
    errors: List[str] = []

    for doc_path in TARGET_DOCS:
        if not doc_path.exists():
            errors.append(f"Missing target doc: {doc_path.relative_to(ROOT).as_posix()}")
            continue
        text = doc_path.read_text(encoding="utf-8")
        rel = doc_path.relative_to(ROOT).as_posix()

        # 1. Quoted report_metrics block must be present and match exact generated output
        m = re.search(
            re.escape(BEGIN_MARKER) + r"[\s\S]*?" + re.escape(END_MARKER),
            text,
        )
        if not m:
            errors.append(f"{rel}: missing {BEGIN_MARKER} ... {END_MARKER} generated metrics block")
        elif m.group(0).strip() != expected_block.strip():
            errors.append(
                f"{rel}: quoted metrics block disagrees with `python scripts/report_metrics.py` output"
            )

        # 2. Check for stale numbers outside explicitly historical ledger tables/appendices
        if rel in ("docs/AUDIT_REPORT.md", "docs/ARCHITECTURE.md"):
            for pat, desc in FORBIDDEN_STALE_PATTERNS:
                if re.search(pat, text):
                    errors.append(f"{rel}: contains {desc} (matched `{pat}`)")
            if rel == "docs/ARCHITECTURE.md":
                # Verify key file counts match current measured lines
                kf = metrics["key_files"]
                db_m = re.search(r"`database\.py`\s*\(`([\d,]+)`", text)
                if db_m and int(db_m.group(1).replace(",", "")) != kf["backend/app/core/database.py"]:
                    errors.append(
                        f"{rel}: database.py line count `{db_m.group(1)}` != actual `{kf['backend/app/core/database.py']}`"
                    )
                udb_m = re.search(r"`users_db\.py`\s*\(`([\d,]+)`\)", text)
                if udb_m and int(udb_m.group(1).replace(",", "")) != kf["backend/app/repositories/users_db.py"]:
                    errors.append(
                        f"{rel}: users_db.py line count `{udb_m.group(1)}` != actual `{kf['backend/app/repositories/users_db.py']}`"
                    )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate and check canonical SecureStamp repository metrics.")
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    parser.add_argument("--check", action="store_true", help="Fail if documentation disagrees with generated metrics.")
    parser.add_argument("--run-tests", action="store_true", help="Run full unittest discovery to capture runtime pass/skip counts.")
    args = parser.parse_args()

    metrics = collect_metrics(run_tests=args.run_tests)
    if args.json:
        print(json.dumps(metrics, indent=2))
    else:
        print(format_markdown_block(metrics))

    if args.check:
        errors = check_docs_sync(metrics)
        if errors:
            print("\n[METRICS DRIFT FAIL]", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print("\n[METRICS SYNC OK] All audited documentation matches live metrics.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
