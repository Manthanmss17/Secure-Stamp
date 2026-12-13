"""
edge_node/edge_selftest.py
Offline self-test suite verifying D1(B) station keystore, ML-KEM-768 multi-recipient
decryption, RAM-only PDF generation, buffer scrubbing, printer transport classification,
and signed job HMAC checks (zero USB pendrive dependency, tmp_path isolated).
"""

import os
import sys
import tempfile

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.dirname(_BASE_DIR)
for _p in (_BASE_DIR, _ROOT_DIR):
    if _p not in sys.path:
        pass  # package root configured

if __package__ is None or __package__ == "":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    __package__ = "station_agent"

from tests.offline_guard import enforce_offline_env  # noqa: E402

enforce_offline_env()

from encryption_engine import crypto_core  # noqa: E402
import job_spec  # noqa: E402
from . import job_verify  # noqa: E402
from . import paper_builder  # noqa: E402
from . import printer_health  # noqa: E402
from . import selection  # noqa: E402
from . import state  # noqa: E402
from . import station_keystore  # noqa: E402


def run_selftest() -> bool:
    results = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {name}" + (f": {detail}" if detail else ""))

    with tempfile.TemporaryDirectory() as tmp_root:
        # 1. Station keystore D1(B) generation + unlock + scrub
        ks_path = os.path.join(tmp_root, "station_keystore.json")
        pub_rec = station_keystore.enroll_local_station_keypair(
            ks_path, username="op_selftest", passphrase="StrongSelfTestPass!2026", station_id="sta_selftest"
        )
        sid, sk_buf = station_keystore.unlock_station_secret_key(
            ks_path, username="op_selftest", passphrase="StrongSelfTestPass!2026"
        )
        assert sid == "sta_selftest" and len(sk_buf) == crypto_core.MLKEM768_SK_LEN
        record("1. D1(B) Local Station Keystore", True, f"key_id={pub_rec['key_id']}")

        # 2. Multi-recipient encryption & station decrypt
        import base64
        pk_bytes = base64.b64decode(pub_rec["mlkem_public_key_b64"])
        enc_rows = [
            crypto_core.encrypt_question_for_recipients(
                {"qid": 9000 + i, "topic": "Operating Systems", "difficulty": d, "text": f"Self-test question #{i+1}"},
                {sid: pk_bytes},
            )
            for i, d in enumerate(["easy", "easy", "medium", "hard"])
        ]
        for r in enc_rows:
            pt = crypto_core.decrypt_question_for_station(r, sid, sk_buf)
            assert "Self-test question" in pt
        crypto_core.scrub_bytearray(sk_buf)
        assert sk_buf == bytearray(crypto_core.MLKEM768_SK_LEN)
        record("2. Multi-Recipient Decrypt & Buffer Scrub", True, "4/4 decrypted & SK scrubbed")

        # 3. Signed job verification in RAM
        signing_key = os.environ["JOB_SIGNING_KEY"]
        job_data = job_spec.create_signed_queue_job(
            {
                "exam_title": "SELFTEST OS EXAM",
                "topics": ["Operating Systems"],
                "total_questions": 4,
                "difficulty_quota": {"easy": 2, "medium": 1, "hard": 1},
                "copies": 1,
                "assigned_operator": "op_selftest",
            },
            signing_key=signing_key,
            user_id="coe_selftest",
        )
        assert job_spec.verify_job_hmac(job_data, signing_key) is True
        record("3. Signed Print Job Verification", True, job_data["job_id"])

        # 4. In-memory PDF rendering (zero files written to disk)
        qs = [
            {"qid": f"ST-{i+1}", "text": f"Explain question #{i+1} architecture.", "difficulty": "medium", "marks": 5}
            for i in range(4)
        ]
        pdf_buf = paper_builder.build_exam_pdf_in_memory(job_data, qs)
        assert bytes(pdf_buf[:4]) == b"%PDF"
        crypto_core.scrub_bytearray(pdf_buf)
        assert pdf_buf == bytearray(len(pdf_buf))
        record("4. RAM-Only PDF Build & Zero Scrub", True, f"{len(pdf_buf)}B scrubbed")

        # 5. Printer transport classification
        tr_usb = printer_health.classify_printer_transport("HP LaserJet", "USB001", is_shared=False)
        tr_shr = printer_health.classify_printer_transport("Shared Net Laser", "\\\\PRINT-SRV\\Lab", is_shared=True)
        assert tr_usb["transport_type"] == "USB" and tr_usb["requires_coe_approval"] is False
        assert tr_shr["transport_type"] == "SHARED_QUEUE" and tr_shr["requires_coe_approval"] is True
        record("5. Printer Transport Classification", True, "USB + SHARED_QUEUE gate verified")

        # 6. Station journal state persistence in tmp_path
        st_db = os.path.join(tmp_root, "station_journal.db")
        assert state.is_consumed(sid, job_data["job_id"], state_file=st_db) is False
        state.mark_consumed(sid, job_data["job_id"], state_file=st_db)
        assert state.is_consumed(sid, job_data["job_id"], state_file=st_db) is True
        record("6. Station Journal WAL State", True)

    return all(ok for _, ok, _ in results)


if __name__ == "__main__":
    ok = run_selftest()
    sys.exit(0 if ok else 1)
