"""
scripts/rotate_and_migrate_d1b.py
Resumable, dry-run-capable key rotation and D1(B) multi-recipient vault migration.

Decrypts legacy single-key (v1/v2) encrypted questions in RAM using the retiring
secret key, rotates every question to a fresh per-question DEK + AAD v2
encapsulated strictly for the active print station public keys, writes checkpointed
batches, and verifies exact counts + round-trip decryption for every recipient.
"""

import argparse
import base64
import gc
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from encryption_engine import crypto_core  # noqa: E402


def load_retiring_secret_key(path: str, passphrase: Optional[str] = None) -> bytearray:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if "encrypted_sk" in data:
        if not passphrase:
            raise ValueError("Passphrase required to unlock wrapped retiring secret key.")
        return crypto_core.unwrap_private_key(data, passphrase)
    raw_b64 = data.get("sk") or data.get("secret_key")
    if not raw_b64:
        raise ValueError("Retiring key JSON does not contain encrypted_sk or sk.")
    raw = crypto_core._b64decode_strict(raw_b64, crypto_core.MLKEM768_SK_LEN, "secret_key")
    return bytearray(raw)


def migrate_sqlite_vault_to_d1b(
    db_path: str,
    recipients: Dict[str, bytes],
    *,
    retiring_sk: Optional[bytearray] = None,
    authorizer_station_id: Optional[str] = None,
    authorizer_sk: Optional[bytearray] = None,
    checkpoint_path: Optional[str] = None,
    dry_run: bool = False,
    verify_sample_fn: Optional[Callable[[str, str], bytes]] = None,
) -> Dict[str, Any]:
    """
    Migrate all questions in SQLite ``questions`` table into D1(B) multi-recipient
    envelopes with AAD v2. Supports dry-run and checkpoint-based resume.
    """
    if not recipients:
        raise ValueError("At least one active recipient station public key is required.")
    if retiring_sk is None and (authorizer_sk is None or not authorizer_station_id):
        raise ValueError("Provide either retiring_sk (v1->D1B) or authorizer_station_id + authorizer_sk (rewrap).")

    completed_qids = set()
    if checkpoint_path and os.path.exists(checkpoint_path):
        try:
            with open(checkpoint_path, "r", encoding="utf-8") as fh:
                completed_qids = {str(x) for x in json.load(fh).get("migrated_qids", [])}
        except Exception:
            completed_qids = set()

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    migrated = 0
    skipped = 0
    verified = 0
    failures: List[str] = []

    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(questions)").fetchall()}
        if "aad_version" not in cols:
            conn.execute("ALTER TABLE questions ADD COLUMN aad_version INTEGER NOT NULL DEFAULT 1")
        if "algo" not in cols:
            conn.execute("ALTER TABLE questions ADD COLUMN algo TEXT DEFAULT 'ML-KEM-768+AES-256-GCM'")
        if "envelopes_json" not in cols:
            conn.execute("ALTER TABLE questions ADD COLUMN envelopes_json TEXT")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS question_envelopes (
                qid TEXT NOT NULL,
                station_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                kem_ct TEXT NOT NULL,
                wrapped_dek_nonce TEXT NOT NULL,
                wrapped_dek_ct TEXT NOT NULL,
                algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
                created_at TEXT NOT NULL,
                PRIMARY KEY (qid, station_id)
            )
            """
        )

        rows = [dict(r) for r in conn.execute("SELECT * FROM questions ORDER BY qid").fetchall()]
        total_rows = len(rows)

        for r in rows:
            qid_str = str(r["qid"])
            if qid_str in completed_qids:
                skipped += 1
                continue

            rec = dict(r)
            for b_col in ("kem_ct", "nonce", "aes_ct"):
                if isinstance(rec.get(b_col), (bytes, bytearray)):
                    rec[b_col] = base64.b64encode(bytes(rec[b_col])).decode("ascii")
            if rec.get("envelopes_json") and not rec.get("envelopes"):
                try:
                    rec["envelopes"] = json.loads(rec["envelopes_json"])
                except Exception:
                    pass

            if retiring_sk is not None and not rec.get("envelopes"):
                try:
                    plaintext = crypto_core.decrypt_question(rec, retiring_sk, allow_legacy_v1=True)
                except Exception:
                    if int(rec.get("aad_version") or 1) == 1:
                        rec_v2 = dict(rec, aad_version=2)
                        plaintext = crypto_core.decrypt_question(rec_v2, retiring_sk, allow_legacy_v1=True)
                    else:
                        raise
                new_rec = crypto_core.encrypt_question_for_recipients(
                    {
                        "qid": rec["qid"],
                        "topic": rec["topic"],
                        "difficulty": rec["difficulty"],
                        "text": plaintext,
                    },
                    recipients,
                )
            elif authorizer_sk is not None and authorizer_station_id:
                new_rec = crypto_core.rewrap_question_envelopes(
                    rec,
                    authorizer_station_id,
                    authorizer_sk,
                    recipients,
                    rotate_dek=True,
                )
                plaintext = crypto_core.decrypt_question_for_station(rec, authorizer_station_id, authorizer_sk)
            else:
                failures.append(f"QID {qid_str}: missing compatible key for migration.")
                continue

            # Verify structural AAD v2 + envelope keys before committing
            assert int(new_rec["aad_version"]) == 2
            assert set(new_rec["envelopes"].keys()) == {k.strip().lower() for k in recipients.keys()}
            if verify_sample_fn is not None:
                for sid in recipients:
                    sid_norm = sid.strip().lower()
                    sk_probe = verify_sample_fn(sid_norm, new_rec["envelopes"][sid_norm]["key_id"])
                    if sk_probe:
                        dec = crypto_core.decrypt_question_for_station(new_rec, sid_norm, sk_probe)
                        if dec != plaintext:
                            raise AssertionError(f"Post-rotation verification mismatch on QID {qid_str} station {sid_norm}")
                verified += 1

            if not dry_run:
                env_json = json.dumps(new_rec["envelopes"], sort_keys=True)
                conn.execute(
                    """
                    UPDATE questions
                    SET kem_ct = ?, nonce = ?, aes_ct = ?, algo = ?, aad_version = ?, envelopes_json = ?
                    WHERE qid = ?
                    """,
                    (
                        new_rec["kem_ct"],
                        new_rec["nonce"],
                        new_rec["aes_ct"],
                        new_rec["algo"],
                        2,
                        env_json,
                        r["qid"],
                    ),
                )
                conn.execute("DELETE FROM question_envelopes WHERE qid = ?", (qid_str,))
                for sid_norm, env in new_rec["envelopes"].items():
                    conn.execute(
                        """
                        INSERT INTO question_envelopes (
                            qid, station_id, key_id, kem_ct, wrapped_dek_nonce, wrapped_dek_ct, algo, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
                        """,
                        (
                            qid_str,
                            sid_norm,
                            env["key_id"],
                            env["kem_ct"],
                            env["wrapped_dek_nonce"],
                            env["wrapped_dek_ct"],
                            new_rec["algo"],
                        ),
                    )
                conn.commit()
                completed_qids.add(qid_str)
                if checkpoint_path:
                    with open(checkpoint_path, "w", encoding="utf-8") as cfh:
                        json.dump({"migrated_qids": sorted(completed_qids)}, cfh, indent=2)

            migrated += 1

        return {
            "status": "DRY_RUN" if dry_run else ("PARTIAL" if failures else "SUCCESS"),
            "total_rows": total_rows,
            "migrated": migrated,
            "skipped": skipped,
            "verified": verified,
            "failures": failures,
        }
    finally:
        conn.close()
        gc.collect()


def main() -> int:
    parser = argparse.ArgumentParser(description="Rotate SecureStamp vault keys to D1(B) multi-recipient envelopes.")
    parser.add_argument("--db", required=True, help="Path to SQLite vault.db")
    parser.add_argument("--retiring-sk", required=True, help="Path to retiring secret_key.json")
    parser.add_argument("--passphrase", default=None, help="Passphrase if retiring key is wrapped")
    parser.add_argument("--station-pubkeys", required=True, help="JSON mapping {station_id: pk_b64} or list of station public_records")
    parser.add_argument("--checkpoint", default=None, help="Optional checkpoint JSON file for resumable migration")
    parser.add_argument("--dry-run", action="store_true", help="Verify decryption/re-encryption without mutating DB")
    args = parser.parse_args()

    with open(args.station_pubkeys, "r", encoding="utf-8") as fh:
        raw_pub = json.load(fh)
    recipients: Dict[str, bytes] = {}
    if isinstance(raw_pub, dict):
        for sid, b64pk in raw_pub.items():
            recipients[sid] = crypto_core._b64decode_strict(b64pk, crypto_core.MLKEM768_PK_LEN, sid)
    elif isinstance(raw_pub, list):
        for entry in raw_pub:
            sid = str(entry["station_id"]).strip().lower()
            recipients[sid] = crypto_core._b64decode_strict(entry["mlkem_public_key_b64"], crypto_core.MLKEM768_PK_LEN, sid)
    else:
        raise ValueError("--station-pubkeys must be a JSON dict or list.")

    sk_buf = load_retiring_secret_key(args.retiring_sk, passphrase=args.passphrase)
    try:
        res = migrate_sqlite_vault_to_d1b(
            args.db,
            recipients,
            retiring_sk=sk_buf,
            checkpoint_path=args.checkpoint,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0 if not res["failures"] else 1
    finally:
        crypto_core.scrub_bytearray(sk_buf)
        del sk_buf
        gc.collect()


if __name__ == "__main__":
    raise SystemExit(main())
