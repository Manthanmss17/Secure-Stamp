import ast
import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from tests.offline_guard import enforce_offline_env

enforce_offline_env()

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from encryption_engine import crypto_core  # noqa: E402
from station_agent import api as station_api  # noqa: E402


IMPORT_TO_PIP_PKG = {
    "PIL": "pillow",
    "cv2": "opencv-python",
    "docx": "python-docx",
    "dotenv": "python-dotenv",
    "fitz": "pymupdf",
    "fpdf": "fpdf2",
    "jwt": "pyjwt",
    "kyber_py": "kyber-py",
    "multipart": "python-multipart",
    "qrcode": "qrcode",
    "reedsolo": "reedsolo",
    "win32con": "pywin32",
    "win32gui": "pywin32",
    "win32print": "pywin32",
    "win32process": "pywin32",
    "win32ui": "pywin32",
    "zxingcpp": "zxing-cpp",
}

LOCAL_MODULES = {
    "audit_log",
    "backend",
    "dedup_engine",
    "diagram_extractor",
    "encryption_engine",
    "fingerprinting",
    "forensics",
    "glm_ocr",
    "ingestion",
    "job_spec",
    "ocr_preprocessor",
    "pattern_schema",
    "question_classifier",
    "question_segmenter",
    "security_config",
    "server",
    "spell_corrector",
    "station_agent",
    "tests",
    "upload_supabase",
}


def _extract_unconditional_imports(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    found: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


def _parse_pinned_reqs(req_path: Path) -> dict[str, str]:
    pkgs: dict[str, str] = {}
    for raw in req_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        spec = line.split(";", 1)[0].split("--hash=", 1)[0].rstrip(" \\").strip()
        if "==" not in spec:
            raise AssertionError(f"Unpinned requirement in {req_path.name}: {raw!r}")
        name_part, ver_part = spec.split("==", 1)
        base_name = name_part.split("[", 1)[0].strip().lower().replace("_", "-")
        pkgs[base_name] = ver_part.strip()
    return pkgs


def _parse_lock_hashes(lock_path: Path) -> dict[str, list[str]]:
    """Parse package -> sha256 hashes from a pip hashed requirements file."""
    entries: dict[str, list[str]] = {}
    current_pkg: str | None = None
    for raw in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", line)
        if not line.startswith("--hash="):
            spec = line.split(";", 1)[0].split("--hash=", 1)[0].rstrip(" \\").strip()
            if "==" not in spec:
                raise AssertionError(f"Unpinned lock entry: {raw!r}")
            name_part, _ = spec.split("==", 1)
            current_pkg = name_part.split("[", 1)[0].strip().lower().replace("_", "-")
            entries.setdefault(current_pkg, [])
        if hashes:
            if current_pkg is None:
                raise AssertionError(f"Orphan --hash line in {lock_path.name}: {raw!r}")
            entries[current_pkg].extend(hashes)
    return entries


class TestT5DependenciesAndMlkemBoot(unittest.TestCase):
    def test_requirements_txt_pinned_and_covers_unconditional_imports(self):
        reqs = _parse_pinned_reqs(ROOT / "requirements.txt")
        runtime_files = []
        for folder in ("backend", "station_agent", "encryption_engine", "fingerprinting", "forensics"):
            runtime_files.extend((ROOT / folder).rglob("*.py"))
        for fname in (
            "server.py", "audit_log.py", "job_spec.py", "pattern_schema.py",
            "security_config.py", "ingestion.py", "dedup_engine.py",
        ):
            p = ROOT / fname
            if p.exists():
                runtime_files.append(p)

        missing = set()
        stdlib = sys.stdlib_module_names
        for fpath in runtime_files:
            if fpath.name in ("test_roundtrip.py", "ingest.py", "keygen.py", "status.py", "upload_supabase.py"):
                continue
            for mod in _extract_unconditional_imports(fpath):
                if mod in stdlib or mod in LOCAL_MODULES:
                    continue
                pip_name = IMPORT_TO_PIP_PKG.get(mod, mod.lower().replace("_", "-"))
                if pip_name not in reqs:
                    missing.add((str(fpath.relative_to(ROOT)), mod, pip_name))
        self.assertEqual(missing, set(), f"Unconditional imports missing from requirements.txt: {missing}")

    def test_requirements_lock_exists_and_pins_all_core_packages(self):
        lock_path = ROOT / "requirements.lock.txt"
        self.assertTrue(lock_path.exists(), "requirements.lock.txt must exist")
        core = _parse_pinned_reqs(ROOT / "requirements.txt")
        locked = _parse_pinned_reqs(lock_path)
        for pkg, ver in core.items():
            self.assertIn(pkg, locked, f"{pkg} missing from requirements.lock.txt")
            self.assertEqual(locked[pkg], ver)
        lock_hashes = _parse_lock_hashes(lock_path)
        self.assertEqual(set(locked.keys()), set(lock_hashes.keys()))
        unhashed = [pkg for pkg, hashes in lock_hashes.items() if not hashes]
        self.assertEqual(unhashed, [], f"Unhashed packages in requirements.lock.txt: {unhashed}")

    def test_frontend_package_lock_has_integrity_hashes_and_no_unused_deps(self):
        lock_file = ROOT / "frontend" / "package-lock.json"
        self.assertTrue(lock_file.exists())
        data = json.loads(lock_file.read_text(encoding="utf-8"))
        packages = data.get("packages") or {}
        self.assertNotIn("node_modules/axios", packages)
        self.assertNotIn("node_modules/lucide-react", packages)
        missing_hashes = [
            k for k, v in packages.items()
            if k and not str(v.get("integrity") or "").startswith("sha512-")
        ]
        self.assertEqual(missing_hashes, [], f"Frontend deps without sha512 integrity hash: {missing_hashes}")

    def test_mlkem_boot_self_test_non_prod_and_kat(self):
        with patch.dict(os.environ, {"SECURESTAMP_ENV": "test"}, clear=False):
            info = crypto_core.mlkem_boot_self_test()
            self.assertEqual(info["backend"], "kyber_py")
            self.assertFalse(info["constant_time"])
            self.assertTrue(info["kat_passed"])

    def test_mlkem_boot_self_test_prod_fails_with_clear_install_message(self):
        with patch.object(crypto_core, "_HAS_LIBOQS", False), \
             patch.dict(os.environ, {"SECURESTAMP_ENV": ""}, clear=False):
            with self.assertRaises(RuntimeError) as ctx:
                crypto_core.mlkem_boot_self_test()
            msg = str(ctx.exception)
            self.assertIn("liboqs", msg)
            self.assertIn("RUNBOOK.md", msg)

    def test_station_app_runs_mlkem_boot_self_test_on_startup(self):
        with patch.object(crypto_core, "mlkem_boot_self_test", return_value={"backend": "kyber_py", "constant_time": False, "kat_passed": True}) as mock_boot:
            with TestClient(station_api.station_app):
                pass
            mock_boot.assert_called_once()


if __name__ == "__main__":
    unittest.main()
