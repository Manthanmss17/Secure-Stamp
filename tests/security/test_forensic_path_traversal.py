"""Security tests for F-01: Forensic investigation_id validation and path traversal defense."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ["SUPABASE_URL"] = ""
os.environ["SUPABASE_SERVICE_KEY"] = ""
os.environ["SUPABASE_ANON_KEY"] = ""
os.environ["SUPABASE_KEY"] = ""

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
from fingerprinting import fingerprint_registry
import server


class TestForensicPathTraversal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.storage = self.root / "forensic_storage"
        self.storage.mkdir()
        self.outside_dir = self.root / "outside_victim"
        self.outside_dir.mkdir()
        self.canary = self.outside_dir / "keep_me.txt"
        self.canary.write_text("do-not-delete", encoding="utf-8")
        self.db_path = str(self.root / "vault.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_registry_rejects_traversal_and_absolute_paths(self):
        bad_ids = [
            ".",
            "..",
            "%2e%2e",
            "../outside_victim",
            "..\\outside_victim",
            "INV-ABCDEF123456/../../outside_victim",
            str(self.outside_dir),
            "/etc",
            "C:\\Windows",
            "inv-abcdef123456",
            "INV-123",
            "",
        ]
        for bad in bad_ids:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    fingerprint_registry.delete_forensic_investigation(
                        bad, db_path=self.db_path, storage_root=str(self.storage)
                    )
                with self.assertRaises(ValueError):
                    fingerprint_registry.get_forensic_investigation(bad, db_path=self.db_path)
        self.assertTrue(self.canary.exists())

    def test_registry_rejects_symlink_storage_dir(self):
        link_path = self.storage / "INV-AABBCCDD1122"
        try:
            os.symlink(str(self.outside_dir), str(link_path), target_is_directory=True)
            with self.assertRaises(ValueError):
                fingerprint_registry.delete_forensic_investigation(
                    "INV-AABBCCDD1122", db_path=self.db_path, storage_root=str(self.storage)
                )
        except (OSError, NotImplementedError):
            # Fallback on unprivileged Windows hosts: exercise symlink guard directly
            link_path.mkdir(exist_ok=True)
            with patch("fingerprinting.fingerprint_registry.os.path.islink", return_value=True):
                with self.assertRaises(ValueError):
                    fingerprint_registry.delete_forensic_investigation(
                        "INV-AABBCCDD1122", db_path=self.db_path, storage_root=str(self.storage)
                    )
        self.assertTrue(self.canary.exists())

    def test_registry_deletes_valid_direct_child_only(self):
        valid_id = "INV-AABBCC112233"
        child = self.storage / valid_id
        child.mkdir()
        (child / "evidence.png").write_bytes(b"png")
        fingerprint_registry.delete_forensic_investigation(
            valid_id, db_path=self.db_path, storage_root=str(self.storage)
        )
        self.assertFalse(child.exists())
        self.assertTrue(self.canary.exists())

    def test_api_routes_reject_malicious_investigation_ids(self):
        app_overrides = {server.require_coe: lambda: {"role": "COE", "username": "coe_test"}}
        with (
            patch.dict(server.app.dependency_overrides, app_overrides),
            patch.object(server, "VAULT_DB_PATH", self.db_path),
            patch.object(fingerprint_registry, "LOCAL_FORENSIC_STORAGE_DIR", str(self.storage)),
        ):
            client = TestClient(server.app)
            for payload in ("%2e", "%2e%2e", "..%2foutside_victim", "C:%5CWindows", "INV-BAD", "inv-aabbcc112233"):
                res_del = client.delete(f"/api/forensics/{payload}")
                self.assertIn(res_del.status_code, (400, 404, 422), (payload, res_del.text))
                res_get = client.get(f"/api/forensics/{payload}")
                self.assertIn(res_get.status_code, (400, 404, 422), (payload, res_get.text))
                res_rep = client.get(f"/api/forensics/{payload}/report")
                self.assertIn(res_rep.status_code, (400, 404, 422), (payload, res_rep.text))
        self.assertTrue(self.canary.exists())


if __name__ == "__main__":
    unittest.main()
