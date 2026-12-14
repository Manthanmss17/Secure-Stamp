"""
station_agent/edge_main.py
SecureStamp Print Station Runner (D1-B Zero-Disk-PDF / GDI-Only):
- Unlocks ONLY this station's locally wrapped ML-KEM-768 secret key in RAM
- Verifies signed print job specification via JOB_SIGNING_KEY
- Selects & decrypts authorized D1(B) envelopes in volatile RAM
- Builds PDF strictly in volatile RAM and streams directly to Windows GDI
- Zero plaintext PDF files on disk; scrubs key and text buffers in finally:
"""

import argparse
import gc
import logging
import os
import sys
from typing import Any, Dict, Optional

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if _BASE_DIR not in sys.path:
    pass  # package-relative imports

try:
    from encryption_engine import crypto_core
except ImportError:
    _ROOT_DIR = os.path.dirname(_BASE_DIR)
    if _ROOT_DIR not in sys.path:
        pass  # package root configured
    from encryption_engine import crypto_core

from . import audit_emitter
from . import job_verify
from . import paper_builder
from . import printer_health
from . import selection
from . import station_keystore
from . import wal_journal

logger = logging.getLogger("station_agent.edge_main")


def _assert_station_not_frozen(freeze_db_path: Optional[str] = None) -> None:
    if (os.environ.get("EMERGENCY_PRINT_FREEZE") or "").strip().lower() in ("1", "true", "yes"):
        raise RuntimeError("EMERGENCY_PRINT_FREEZE is active (HTTP 423): offline/station printing blocked.")
    db_cand = freeze_db_path or os.environ.get("VAULT_DB_PATH", "").strip()
    if db_cand and os.path.exists(db_cand):
        import sqlite3
        conn = sqlite3.connect(db_cand, timeout=10.0)
        try:
            row = conn.execute(
                "SELECT control_value FROM system_controls WHERE control_key = 'EMERGENCY_PRINT_FREEZE'"
            ).fetchone()
            if row and str(row[0] or "").strip().lower() in ("1", "true", "yes"):
                raise RuntimeError("EMERGENCY_PRINT_FREEZE is active (HTTP 423): offline/station printing blocked.")
        except sqlite3.Error:
            pass
        finally:
            conn.close()


def run_print_station_job(
    job_payload: Dict[str, Any],
    keystore_path: str,
    username: str,
    passphrase: str,
    *,
    vault_rows: list,
    printer_name: Optional[str] = None,
    allow_shared_queue: bool = False,
    freeze_db_path: Optional[str] = None,
    wal_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Execute a verified print job strictly in RAM -> Windows GDI without writing
    any PDF or plaintext question data to disk.
    """
    _assert_station_not_frozen(freeze_db_path=freeze_db_path)
    wj = wal_journal.WALJournal(wal_path=wal_path)
    wj.assert_clean_or_reverified(operator_reverified=False)

    verified_job = job_verify.verify_job_dict(job_payload)
    readiness = printer_health.evaluate_station_readiness(
        printer_name=printer_name,
        required_sheets=int(verified_job.get("copies") or 1),
        expected_paper_size=str(verified_job.get("paper_size") or "A4"),
        allow_shared_queue=allow_shared_queue,
    )
    if not readiness.get("overall_ready"):
        raise RuntimeError(f"Station readiness blocked printing: {readiness}")

    station_id, sk_buf = station_keystore.unlock_station_secret_key(
        keystore_path, username=username, passphrase=passphrase
    )
    pdf_buf: Optional[bytearray] = None
    decrypted_questions = []
    op_id = f"OP-{verified_job['job_id']}"
    wj.begin_operation(
        op_id,
        job_id=verified_job["job_id"],
        batch_id=str(verified_job.get("locked_batch_id") or verified_job["job_id"]),
        copies_requested=int(verified_job.get("copies") or 1),
        station_id=station_id,
    )
    try:
        def _decrypt(row: Dict[str, Any]) -> str:
            if row.get("envelopes"):
                return crypto_core.decrypt_question_for_station(row, station_id, sk_buf)
            return crypto_core.decrypt_question(row, sk_buf)

        raw_selected, selected_qids, sel_telemetry = selection.select_and_decrypt_for_blueprint(
            all_vault_rows=vault_rows,
            decrypt_fn=_decrypt,
            sections=verified_job.get("sections") or [{"topic": t} for t in (verified_job.get("topics") or ["General"])],
            difficulty_quota=verified_job.get("difficulty_quota") or {},
            key_serial=station_id,
            job_id=verified_job["job_id"],
            assigned_operator=username,
            pattern_blueprint=verified_job.get("pattern_blueprint"),
        )
        decrypted_questions = [dict(q) for q in raw_selected]
        pdf_buf = paper_builder.build_exam_pdf_in_memory(
            verified_job,
            decrypted_questions,
            reserve_fingerprint_zones=True,
        )
        print_res = paper_builder.print_pdf_ram_silently(
            pdf_buf,
            copies=int(verified_job.get("copies") or 1),
            printer_name=printer_name,
            paper_size=str(verified_job.get("paper_size") or "A4"),
        )
        wj.commit_operation(op_id, copies_confirmed=int(verified_job.get("copies") or 1))
        audit_emitter.emit_event(
            "EDGE_PRINT_SUCCESS",
            verified_job["job_id"],
            station_id,
            {
                "operator": username,
                "copies": verified_job.get("copies", 1),
                "selected_count": len(selected_qids),
                "seed_commitment": sel_telemetry.get("seed_commitment", ""),
                "method": print_res.get("method"),
            },
        )
        return {
            "status": "SUCCESS",
            "job_id": verified_job["job_id"],
            "station_id": station_id,
            "selected_qids": selected_qids,
            "print_result": print_res,
        }
    except Exception as exc:
        wj.abort_operation(op_id, str(exc))
        if printer_name:
            try:
                printer_health.purge_printer_spooler(printer_name)
            except Exception:
                pass
        raise
    finally:
        crypto_core.scrub_bytearray(sk_buf)
        crypto_core.scrub_bytearray(pdf_buf)
        for q in decrypted_questions:
            q["text"] = ""
        del sk_buf, pdf_buf, decrypted_questions
        gc.collect()


def main() -> int:
    parser = argparse.ArgumentParser(description="SecureStamp D1(B) Print Station Runner")
    parser.add_argument("--readiness", action="store_true", help="Run workstation and printer transport readiness probe")
    parser.add_argument("--printer", default=None, help="Target physical printer name")
    args = parser.parse_args()
    if args.readiness:
        import json
        print(json.dumps(printer_health.evaluate_station_readiness(printer_name=args.printer), indent=2))
        return 0
    print("Use run_print_station_job(...) or station_agent service to execute signed jobs in RAM.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
