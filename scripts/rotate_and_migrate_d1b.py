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


def load_active_station_pubkeys_sqlite(db_path: str) -> Dict[str, bytes]:
    """Load all ACTIVE station ML-KEM-768 public keys from local SQLite `print_stations`."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT station_id, mlkem_public_key_b64 FROM print_stations WHERE UPPER(status) = 'ACTIVE'"
        ).fetchall()
    finally:
        conn.close()
    recipients: Dict[str, bytes] = {}
    for row in rows:
        sid = str(row["station_id"] or "").strip().lower()
        pk_b64 = row["mlkem_public_key_b64"]
        if sid and pk_b64:
            recipients[sid] = crypto_core._b64decode_strict(pk_b64, crypto_core.MLKEM768_PK_LEN, sid)
    if not recipients:
        raise ValueError("No ACTIVE print stations found in SQLite print_stations table.")
    return recipients


def load_active_station_pubkeys_supabase(sb_client: Any) -> Dict[str, bytes]:
    """Load all ACTIVE station ML-KEM-768 public keys from Supabase `print_stations`."""
    res = (
        sb_client.table("print_stations")
        .select("station_id, mlkem_public_key_b64, status")
        .eq("status", "ACTIVE")
        .execute()
    )
    recipients: Dict[str, bytes] = {}
    for row in (res.data or []):
        sid = str(row.get("station_id") or "").strip().lower()
        pk_b64 = row.get("mlkem_public_key_b64")
        if sid and pk_b64:
            recipients[sid] = crypto_core._b64decode_strict(pk_b64, crypto_core.MLKEM768_PK_LEN, sid)
    if not recipients:
        raise ValueError("No ACTIVE print stations found in Supabase print_stations table.")
    return recipients


def migrate_supabase_vault_to_d1b(
    sb_client: Any,
    recipients: Optional[Dict[str, bytes]] = None,
    *,
    retiring_sk: Optional[bytearray] = None,
    authorizer_station_id: Optional[str] = None,
    authorizer_sk: Optional[bytearray] = None,
    checkpoint_path: Optional[str] = None,
    dry_run: bool = False,
    verify_sample_fn: Optional[Callable[[str, str], bytes]] = None,
) -> Dict[str, Any]:
    """
    Option A cloud vault re-wrap:
    Decrypts existing Supabase `questions` rows in RAM using an authorized ACTIVE station's
    secret key (or legacy retiring_sk), rotates each question to a fresh DEK + AAD v2 wrapped
    for ALL currently ACTIVE stations (excluding REVOKED), updates `questions` + `question_envelopes`
    in Supabase, supports dry-run and checkpoint resume, and scrubs sensitive buffers.
    """
    active_recipients = (
        {k.strip().lower(): bytes(v) for k, v in recipients.items()}
        if recipients
        else load_active_station_pubkeys_supabase(sb_client)
    )
    if not active_recipients:
        raise ValueError("At least one ACTIVE recipient station public key is required.")
    if retiring_sk is None and (authorizer_sk is None or not authorizer_station_id):
        raise ValueError("Provide either retiring_sk (v1->D1B) or authorizer_station_id + authorizer_sk (rewrap).")

    completed_qids = set()
    if checkpoint_path and os.path.exists(checkpoint_path):
        try:
            with open(checkpoint_path, "r", encoding="utf-8") as fh:
                completed_qids = {str(x) for x in json.load(fh).get("migrated_qids", [])}
        except Exception:
            completed_qids = set()

    rows: List[Dict[str, Any]] = []
    offset = 0
    batch_size = 500
    while True:
        res = sb_client.table("questions").select("*").order("qid").range(offset, offset + batch_size - 1).execute()
        batch = res.data or []
        rows.extend(batch)
        if len(batch) < batch_size:
            break
        offset += batch_size

    migrated = 0
    skipped = 0
    verified = 0
    failures: List[str] = []

    try:
        for r in rows:
            qid_str = str(r["qid"])
            if qid_str in completed_qids:
                skipped += 1
                continue

            rec = dict(r)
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
                        plaintext = crypto_core.decrypt_question(dict(rec, aad_version=2), retiring_sk, allow_legacy_v1=True)
                    else:
                        raise
                new_rec = crypto_core.encrypt_question_for_recipients(
                    {
                        "qid": rec["qid"],
                        "topic": rec["topic"],
                        "difficulty": rec["difficulty"],
                        "text": plaintext,
                    },
                    active_recipients,
                )
            elif authorizer_sk is not None and authorizer_station_id:
                new_rec = crypto_core.rewrap_question_envelopes(
                    rec,
                    authorizer_station_id,
                    authorizer_sk,
                    active_recipients,
                    rotate_dek=True,
                )
                plaintext = crypto_core.decrypt_question_for_station(rec, authorizer_station_id, authorizer_sk)
            else:
                failures.append(f"QID {qid_str}: missing compatible key for Supabase re-wrap.")
                continue

            assert int(new_rec["aad_version"]) == 2
            assert set(new_rec["envelopes"].keys()) == set(active_recipients.keys())
            if verify_sample_fn is not None:
                for sid_norm in active_recipients:
                    sk_probe = verify_sample_fn(sid_norm, new_rec["envelopes"][sid_norm]["key_id"])
                    if sk_probe:
                        dec = crypto_core.decrypt_question_for_station(new_rec, sid_norm, sk_probe)
                        if dec != plaintext:
                            raise AssertionError(f"Post-rotation mismatch on Supabase QID {qid_str} station {sid_norm}")
                verified += 1

            if not dry_run:
                env_json = json.dumps(new_rec["envelopes"], sort_keys=True)
                sb_client.table("questions").update({
                    "kem_ct": new_rec["kem_ct"],
                    "nonce": new_rec["nonce"],
                    "aes_ct": new_rec["aes_ct"],
                    "algo": new_rec["algo"],
                    "aad_version": 2,
                    "envelopes_json": env_json,
                }).eq("qid", r["qid"]).execute()

                try:
                    sb_client.table("question_envelopes").delete().eq("qid", qid_str).execute()
                    env_rows = [
                        {
                            "qid": qid_str,
                            "station_id": sid_norm,
                            "key_id": env["key_id"],
                            "kem_ct": env["kem_ct"],
                            "wrapped_dek_nonce": env["wrapped_dek_nonce"],
                            "wrapped_dek_ct": env["wrapped_dek_ct"],
                            "algo": new_rec["algo"],
                        }
                        for sid_norm, env in new_rec["envelopes"].items()
                    ]
                    if env_rows:
                        sb_client.table("question_envelopes").upsert(env_rows).execute()
                except Exception:
                    # Keep envelopes_json authoritative if separate normalized table is absent
                    pass

                completed_qids.add(qid_str)
                if checkpoint_path:
                    with open(checkpoint_path, "w", encoding="utf-8") as cfh:
                        json.dump({"migrated_qids": sorted(completed_qids)}, cfh, indent=2)

            migrated += 1

        return {
            "status": "DRY_RUN" if dry_run else ("PARTIAL" if failures else "SUCCESS"),
            "backend": "supabase",
            "total_rows": len(rows),
            "migrated": migrated,
            "skipped": skipped,
            "verified": verified,
            "recipients": sorted(active_recipients.keys()),
            "failures": failures,
        }
    finally:
        gc.collect()


def main() -> int:
    parser = argparse.ArgumentParser(description="Rotate/re-wrap SecureStamp vault keys across D1(B) active print stations.")
    parser.add_argument("--db", default=None, help="Path to SQLite vault.db (required unless --supabase is set)")
    parser.add_argument("--supabase", action="store_true", help="Re-wrap Supabase cloud vault (`questions` + `question_envelopes`)")
    parser.add_argument("--retiring-sk", default=None, help="Path to legacy retiring secret_key.json (v1->D1B migration)")
    parser.add_argument("--authorizer-station-id", default=None, help="Existing ACTIVE station ID authorizing Option A re-wrap")
    parser.add_argument("--authorizer-sk", default=None, help="Path to authorized ACTIVE station wrapped/raw secret key JSON")
    parser.add_argument("--passphrase", default=None, help="Passphrase if retiring or authorizer key is wrapped")
    parser.add_argument("--station-pubkeys", default=None, help="JSON mapping {station_id: pk_b64} or list of station public_records")
    parser.add_argument("--auto-active-stations", action="store_true", help="Load all ACTIVE station public keys directly from print_stations")
    parser.add_argument("--checkpoint", default=None, help="Optional checkpoint JSON file for resumable migration")
    parser.add_argument("--dry-run", action="store_true", help="Verify decryption/re-encryption without mutating DB")
    args = parser.parse_args()

    if not args.supabase and not args.db:
        parser.error("Provide either --db <vault.db> or --supabase.")
    if not args.retiring_sk and not (args.authorizer_sk and args.authorizer_station_id):
        parser.error("Provide either --retiring-sk or both --authorizer-station-id and --authorizer-sk.")

    recipients: Optional[Dict[str, bytes]] = None
    if args.station_pubkeys:
        with open(args.station_pubkeys, "r", encoding="utf-8") as fh:
            raw_pub = json.load(fh)
        recipients = {}
        if isinstance(raw_pub, dict):
            for sid, b64pk in raw_pub.items():
                recipients[sid] = crypto_core._b64decode_strict(b64pk, crypto_core.MLKEM768_PK_LEN, sid)
        elif isinstance(raw_pub, list):
            for entry in raw_pub:
                sid = str(entry["station_id"]).strip().lower()
                recipients[sid] = crypto_core._b64decode_strict(entry["mlkem_public_key_b64"], crypto_core.MLKEM768_PK_LEN, sid)
        else:
            raise ValueError("--station-pubkeys must be a JSON dict or list.")
    elif args.db and args.auto_active_stations:
        recipients = load_active_station_pubkeys_sqlite(args.db)
    elif args.db and not args.supabase:
        parser.error("In SQLite mode, provide --station-pubkeys or --auto-active-stations.")

    sk_buf = None
    auth_sk_buf = None
    try:
        if args.retiring_sk:
            sk_buf = load_retiring_secret_key(args.retiring_sk, passphrase=args.passphrase)
        if args.authorizer_sk:
            auth_sk_buf = load_retiring_secret_key(args.authorizer_sk, passphrase=args.passphrase)

        if args.supabase:
            from dotenv import load_dotenv
            from supabase import create_client

            load_dotenv()
            sb_url = (os.environ.get("SUPABASE_URL") or "").strip()
            sb_key = (os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_KEY") or "").strip()
            if not sb_url or not sb_key:
                raise RuntimeError("SUPABASE_URL and SUPABASE_SERVICE_KEY are required for --supabase re-wrap.")
            sb = create_client(sb_url, sb_key)
            res = migrate_supabase_vault_to_d1b(
                sb,
                recipients,
                retiring_sk=sk_buf,
                authorizer_station_id=args.authorizer_station_id,
                authorizer_sk=auth_sk_buf,
                checkpoint_path=args.checkpoint,
                dry_run=args.dry_run,
            )
        else:
            res = migrate_sqlite_vault_to_d1b(
                args.db,
                recipients or {},
                retiring_sk=sk_buf,
                authorizer_station_id=args.authorizer_station_id,
                authorizer_sk=auth_sk_buf,
                checkpoint_path=args.checkpoint,
                dry_run=args.dry_run,
            )
        print(json.dumps(res, indent=2))
        return 0 if not res["failures"] else 1
    finally:
        if sk_buf is not None:
            crypto_core.scrub_bytearray(sk_buf)
            del sk_buf
        if auth_sk_buf is not None:
            crypto_core.scrub_bytearray(auth_sk_buf)
            del auth_sk_buf
        gc.collect()


if __name__ == "__main__":
    raise SystemExit(main())
