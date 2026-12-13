"""Security tests for E-01 (keygen overwrite/wrap/ACL), E-02 (pagination/insert-only), E-03 (zero-upload FAILED)."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from encryption_engine import crypto_core, keygen, upload_supabase


class TestEncryptionEngineOps(unittest.TestCase):
    def test_keygen_refuses_overwrite_and_writes_wrapped_sk(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            keygen.generate_keypair(tmpdir, passphrase="StrongKeygenPassphrase!2026")
            pub_file = Path(tmpdir) / "public_key.json"
            sec_file = Path(tmpdir) / "secret_key.json"
            self.assertTrue(pub_file.exists())
            self.assertTrue(sec_file.exists())

            sec_data = json.loads(sec_file.read_text(encoding="utf-8"))
            self.assertTrue(sec_data.get("wrapped"))
            self.assertNotIn("secret_key", sec_data)
            self.assertNotIn("sk", sec_data)
            self.assertIn("encrypted_sk", sec_data)

            unwrapped = crypto_core.unwrap_private_key(sec_data, "StrongKeygenPassphrase!2026")
            self.assertEqual(len(unwrapped), 2400)
            crypto_core.scrub_bytearray(unwrapped)

            with self.assertRaises(FileExistsError):
                keygen.generate_keypair(tmpdir, passphrase="StrongKeygenPassphrase!2026", force=False)

            keygen.generate_keypair(tmpdir, passphrase="AnotherStrongPassphrase!2026", force=True)

    def test_get_existing_qids_paginates_past_1000_rows(self):
        all_rows = [{"qid": i} for i in range(1, 1505)]

        class _FakeExec:
            def __init__(self, data):
                self.data = data

        class _FakeQuery:
            def __init__(self, rows):
                self._rows = rows
                self._s = 0
                self._e = 999

            def select(self, *_a, **_kw):
                return self

            def order(self, *_a, **_kw):
                return self

            def range(self, s, e):
                self._s, self._e = s, e
                return self

            def execute(self):
                return _FakeExec(self._rows[self._s : self._e + 1])

        class _FakeClient:
            def table(self, name):
                assert name == "questions"
                return _FakeQuery(all_rows)

        qids = upload_supabase.get_existing_qids(_FakeClient())
        self.assertEqual(len(qids), 1504)
        self.assertIn(1504, qids)

    def test_upload_records_returns_failed_when_zero_uploaded_and_uses_insert(self):
        actions = []

        class _FailingQuery:
            def select(self, *_a, **_kw):
                return self

            def insert(self, rows):
                actions.append(("insert", len(rows) if isinstance(rows, list) else 1))
                return self

            def execute(self):
                raise RuntimeError("RLS or constraint failure")

        class _FakeClient:
            def table(self, _name):
                return _FailingQuery()

        records = [{"qid": 1, "topic": "OS", "difficulty": "easy", "kem_ct": "a", "nonce": "b", "aes_ct": "c"}]
        with patch.object(upload_supabase, "get_supabase_client", return_value=_FakeClient()):
            res = upload_supabase.upload_records(records, skip_existing=False, overwrite=False)
        self.assertEqual(res["status"], "FAILED")
        self.assertEqual(res["uploaded"], 0)
        self.assertEqual(res["failed"], 1)
        self.assertTrue(any(act[0] == "insert" for act in actions))


if __name__ == "__main__":
    unittest.main()
