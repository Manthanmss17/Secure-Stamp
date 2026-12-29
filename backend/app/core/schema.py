"""SQLite WAL schema initialization & strict governance bootstrap."""

import datetime
import json
import logging
import os
import re
import sqlite3
import uuid

import pattern_schema as _pattern_schema
import security_config as _sec_cfg
from backend.app.core import runtime as rt
import threading
from backend.app.core.database import connect_sqlite, get_postgres_pool

logger = rt.logger


_DEFAULT_CURRICULUM_SUBJECTS = [
    ("SUBJ-FE-S1-EM1", "FE", "FE", "Sem I", "FEC101", "Engineering Mathematics I"),
    ("SUBJ-FE-S1-EP1", "FE", "FE", "Sem I", "FEC102", "Engineering Physics I"),
    ("SUBJ-FE-S1-EC1", "FE", "FE", "Sem I", "FEC103", "Engineering Chemistry I"),
    ("SUBJ-FE-S1-EME", "FE", "FE", "Sem I", "FEC104", "Engineering Mechanics"),
    ("SUBJ-FE-S1-BEE", "FE", "FE", "Sem I", "FEC105", "Basic Electrical Engineering"),
    ("SUBJ-FE-S2-EM2", "FE", "FE", "Sem II", "FEC201", "Engineering Mathematics II"),
    ("SUBJ-FE-S2-EP2", "FE", "FE", "Sem II", "FEC202", "Engineering Physics II"),
    ("SUBJ-FE-S2-EC2", "FE", "FE", "Sem II", "FEC203", "Engineering Chemistry II"),
    ("SUBJ-FE-S2-CPR", "FE", "FE", "Sem II", "FEC204", "C Programming"),
    ("SUBJ-IT-S3-DSA", "IT", "SE", "Sem III", "ITC302", "Data Structures & Analysis"),
    ("SUBJ-IT-S3-DBM", "IT", "SE", "Sem III", "ITC303", "Database Management System"),
    ("SUBJ-IT-S4-OPS", "IT", "SE", "Sem IV", "ITC403", "Operating Systems"),
    ("SUBJ-IT-S4-CNT", "IT", "SE", "Sem IV", "ITC404", "Computer Networks"),
    ("SUBJ-IT-S5-SWE", "IT", "TE", "Sem V", "ITC502", "Software Engineering"),
    ("SUBJ-IT-S5-DMB", "IT", "TE", "Sem V", "ITC503", "Data Mining & Business Intelligence"),
    ("SUBJ-IT-S6-DSC", "IT", "TE", "Sem VI", "ITC601", "Distributed Computing"),
    ("SUBJ-IT-S6-CLC", "IT", "TE", "Sem VI", "ITC603", "Cloud Computing"),
    ("SUBJ-IT-S7-BDA", "IT", "BE", "Sem VII", "ITC701", "Big Data Analytics"),
    ("SUBJ-IT-S7-CYS", "IT", "BE", "Sem VII", "ITC702", "Cyber Security"),
    ("SUBJ-IT-S8-INR", "IT", "BE", "Sem VIII", "ITC801", "Information Retrieval"),
    ("SUBJ-IT-S8-BDS", "IT", "BE", "Sem VIII", "ITDO801", "Blockchain & Distributed Systems"),
    ("SUBJ-CM-S3-DST", "COMPS", "SE", "Sem III", "CSC302", "Discrete Structures"),
    ("SUBJ-CM-S3-DSC", "COMPS", "SE", "Sem III", "CSC303", "Data Structures"),
    ("SUBJ-CM-S4-AOA", "COMPS", "SE", "Sem IV", "CSC402", "Analysis of Algorithms"),
    ("SUBJ-CM-S4-OPS", "COMPS", "SE", "Sem IV", "CSC404", "Operating Systems"),
    ("SUBJ-CM-S5-CNT", "COMPS", "TE", "Sem V", "CSC502", "Computer Networks"),
    ("SUBJ-CM-S5-SPC", "COMPS", "TE", "Sem V", "CSC504", "System Programming & Compiler Construction"),
    ("SUBJ-CM-S6-MLN", "COMPS", "TE", "Sem VI", "CSC602", "Machine Learning"),
    ("SUBJ-CM-S6-AIN", "COMPS", "TE", "Sem VI", "CSC604", "Artificial Intelligence"),
    ("SUBJ-CM-S7-CSS", "COMPS", "BE", "Sem VII", "CSC702", "Cryptography & System Security"),
    ("SUBJ-CM-S8-DSC", "COMPS", "BE", "Sem VIII", "CSC801", "Distributed Computing"),
    ("SUBJ-AI-S3-DSC", "AIDS", "SE", "Sem III", "ADC302", "Data Structures"),
    ("SUBJ-AI-S3-PDS", "AIDS", "SE", "Sem III", "ADC303", "Probability & Statistics for Data Science"),
    ("SUBJ-AI-S4-OPS", "AIDS", "SE", "Sem IV", "ADC402", "Operating Systems"),
    ("SUBJ-AI-S4-MLN", "AIDS", "SE", "Sem IV", "ADC404", "Machine Learning"),
    ("SUBJ-AI-S5-DPL", "AIDS", "TE", "Sem V", "ADC502", "Deep Learning"),
    ("SUBJ-AI-S5-NLP", "AIDS", "TE", "Sem V", "ADC503", "Natural Language Processing"),
    ("SUBJ-AI-S6-BDA", "AIDS", "TE", "Sem VI", "ADC601", "Big Data Analytics"),
    ("SUBJ-AI-S6-CVN", "AIDS", "TE", "Sem VI", "ADC603", "Computer Vision"),
    ("SUBJ-AI-S7-MLO", "AIDS", "BE", "Sem VII", "ADC701", "MLOps"),
    ("SUBJ-AI-S8-GAI", "AIDS", "BE", "Sem VIII", "ADC801", "Generative AI & Ethics"),
    ("SUBJ-EX-S3-EDC", "EXTC", "SE", "Sem III", "ECC302", "Electronic Devices & Circuits"),
    ("SUBJ-EX-S3-DSD", "EXTC", "SE", "Sem III", "ECC303", "Digital System Design"),
    ("SUBJ-EX-S4-SNS", "EXTC", "SE", "Sem IV", "ECC402", "Signals & Systems"),
    ("SUBJ-EX-S4-MCR", "EXTC", "SE", "Sem IV", "ECC404", "Microcontrollers"),
    ("SUBJ-EX-S5-DCM", "EXTC", "TE", "Sem V", "ECC502", "Digital Communication"),
    ("SUBJ-EX-S5-EMB", "EXTC", "TE", "Sem V", "ECC504", "Embedded Systems"),
    ("SUBJ-EX-S6-VLS", "EXTC", "TE", "Sem VI", "ECC602", "VLSI Design"),
    ("SUBJ-EX-S7-WNW", "EXTC", "BE", "Sem VII", "ECC701", "Wireless Networks"),
    ("SUBJ-EX-S8-OPT", "EXTC", "BE", "Sem VIII", "ECC801", "Optical Communication"),
]


_SEMESTER_ORDER = {
    "Sem I": 1,
    "Sem II": 2,
    "Sem III": 3,
    "Sem IV": 4,
    "Sem V": 5,
    "Sem VI": 6,
    "Sem VII": 7,
    "Sem VIII": 8,
}


_SEMESTER_TO_YEAR = {
    "Sem I": "FE",
    "Sem II": "FE",
    "Sem III": "SE",
    "Sem IV": "SE",
    "Sem V": "TE",
    "Sem VI": "TE",
    "Sem VII": "BE",
    "Sem VIII": "BE",
}


_SEMESTER_ALIASES = {
    "1": "Sem I", "i": "Sem I",
    "2": "Sem II", "ii": "Sem II",
    "3": "Sem III", "iii": "Sem III",
    "4": "Sem IV", "iv": "Sem IV",
    "5": "Sem V", "v": "Sem V",
    "6": "Sem VI", "vi": "Sem VI",
    "7": "Sem VII", "vii": "Sem VII",
    "8": "Sem VIII", "viii": "Sem VIII",
}


_SCHEMA_INIT_LOCK = threading.Lock()
_PG_SCHEMA_INIT_DSNS: set[str] = set()


def _ensure_rbac_sqlite_tables() -> None:
    pool = get_postgres_pool()
    if pool is not None:
        dsn = (os.environ.get("DATABASE_URL") or "").strip()
        if dsn in _PG_SCHEMA_INIT_DSNS:
            return
        with _SCHEMA_INIT_LOCK:
            if dsn in _PG_SCHEMA_INIT_DSNS:
                return
            _ensure_rbac_sqlite_tables_unlocked(is_postgres=True)
            _PG_SCHEMA_INIT_DSNS.add(dsn)
        return
    with _SCHEMA_INIT_LOCK:
        _ensure_rbac_sqlite_tables_unlocked(is_postgres=False)


def _ensure_rbac_sqlite_tables_unlocked(*, is_postgres: bool = False) -> None:
    from backend.app.core.auth import hash_operator_password

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        if is_postgres:
            conn.execute("SELECT pg_advisory_xact_lock(73910411)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_operators (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                encrypted_sk TEXT NOT NULL DEFAULT '',
                kdf_salt TEXT NOT NULL DEFAULT '',
                kdf_nonce TEXT NOT NULL DEFAULT '',
                kdf_meta TEXT NOT NULL DEFAULT '',
                active INTEGER NOT NULL DEFAULT 1,
                token_version INTEGER NOT NULL DEFAULT 1,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                is_pilot INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        # Migrate older local SQLite tables lacking key-wrapping columns
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(print_operators)").fetchall()
        }
        for col_name in ("encrypted_sk", "kdf_salt", "kdf_nonce", "kdf_meta"):
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE print_operators ADD COLUMN {col_name} TEXT NOT NULL DEFAULT ''")
        if "security_violations" not in existing_cols:
            conn.execute("ALTER TABLE print_operators ADD COLUMN security_violations INTEGER NOT NULL DEFAULT 0")
        if "last_login" not in existing_cols:
            conn.execute("ALTER TABLE print_operators ADD COLUMN last_login TEXT")
        if "token_version" not in existing_cols:
            conn.execute("ALTER TABLE print_operators ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1")
        if "must_change_password" not in existing_cols:
            conn.execute("ALTER TABLE print_operators ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
        if "is_pilot" not in existing_cols:
            conn.execute("ALTER TABLE print_operators ADD COLUMN is_pilot INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_jobs (
                job_id TEXT PRIMARY KEY,
                exam_title TEXT NOT NULL,
                topics TEXT NOT NULL,
                total_questions INTEGER NOT NULL,
                difficulty_quota TEXT NOT NULL,
                copies INTEGER NOT NULL DEFAULT 1,
                paper_size TEXT DEFAULT 'A4',
                operator_note TEXT NOT NULL DEFAULT '',
                assigned_operator TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                signature TEXT NOT NULL,
                signature_alg TEXT DEFAULT 'Ed25519',
                provisioned_by TEXT,
                not_before TEXT,
                exp TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                blueprint_json TEXT,
                pattern_id TEXT,
                pattern_hash TEXT,
                selected_qids_lock TEXT,
                selected_qids_lock_digest TEXT,
                locked_batch_id TEXT,
                copies_confirmed INTEGER NOT NULL DEFAULT 0,
                idempotency_key TEXT
            )
            """
        )
        job_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(print_jobs)").fetchall()
        }
        if "paper_size" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN paper_size TEXT DEFAULT 'A4'")
        if "signature_alg" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN signature_alg TEXT DEFAULT 'Ed25519'")
        if "provisioned_by" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN provisioned_by TEXT")
        if "not_before" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN not_before TEXT")
        if "exp" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN exp TEXT")
        if "blueprint_json" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN blueprint_json TEXT")
        if "pattern_id" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN pattern_id TEXT")
        if "pattern_hash" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN pattern_hash TEXT")
        if "selected_qids_lock" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN selected_qids_lock TEXT")
        if "selected_qids_lock_digest" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN selected_qids_lock_digest TEXT")
        if "locked_batch_id" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN locked_batch_id TEXT")
        if "copies_confirmed" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN copies_confirmed INTEGER NOT NULL DEFAULT 0")
        if "idempotency_key" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN idempotency_key TEXT")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_print_jobs_idempotency_key ON print_jobs(idempotency_key) WHERE idempotency_key IS NOT NULL"
        )

        bp_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(paper_blueprints)").fetchall()
        }
        if bp_cols and "pattern_id" not in bp_cols:
            # Migrate legacy 3-column paper_blueprints(subject, blueprint_json, updated_at) to canonical schema
            legacy_rows = conn.execute("SELECT subject, blueprint_json, updated_at FROM paper_blueprints").fetchall()
            conn.execute("DROP TABLE paper_blueprints")
            bp_cols = set()
        else:
            legacy_rows = []

        if not bp_cols:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS paper_blueprints (
                    pattern_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL DEFAULT 'General',
                    name TEXT NOT NULL,
                    exam_type TEXT NOT NULL DEFAULT 'CUSTOM',
                    is_system_preset INTEGER NOT NULL DEFAULT 0,
                    blueprint_json TEXT NOT NULL,
                    pattern_hash TEXT NOT NULL,
                    created_by TEXT DEFAULT 'COE-CHIEF',
                    updated_at TEXT NOT NULL
                )
                """
            )
            for l_subj, l_bp_str, l_upd in legacy_rows:
                try:
                    l_bp_obj = json.loads(l_bp_str) if isinstance(l_bp_str, str) else (l_bp_str or {})
                    subj_clean = str(l_subj or "General").strip() or "General"
                    norm_bp = _pattern_schema.normalize_blueprint_payload(l_bp_obj, subject=subj_clean)
                    pid = f"subj_{re.sub(r'[^a-z0-9]+', '_', subj_clean.lower()).strip('_')}"
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO paper_blueprints (
                            pattern_id, subject, name, exam_type, is_system_preset,
                            blueprint_json, pattern_hash, created_by, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pid,
                            subj_clean,
                            str(norm_bp.get("name") or subj_clean),
                            str(norm_bp.get("exam_type") or "CUSTOM"),
                            1 if norm_bp.get("is_system_preset") else 0,
                            json.dumps(norm_bp),
                            _pattern_schema.canonical_pattern_hash(norm_bp),
                            "COE-CHIEF",
                            str(l_upd or datetime.datetime.now(datetime.timezone.utc).isoformat()),
                        ),
                    )
                except Exception as mig_err:
                    logger.warning("Skipped migrating legacy paper_blueprints row '%s': %s", l_subj, mig_err)

        # Institute Admin Governance & Access Control Tables
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS institute_users (
                user_id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL,
                department_code TEXT DEFAULT '',
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                access_valid_from TEXT,
                access_valid_until TEXT,
                token_version INTEGER NOT NULL DEFAULT 1,
                created_by TEXT DEFAULT 'SYSTEM',
                created_at TEXT NOT NULL,
                last_login TEXT,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                is_pilot INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        iu_cols = {r[1] for r in conn.execute("PRAGMA table_info(institute_users)").fetchall()}
        if "last_login" not in iu_cols:
            conn.execute("ALTER TABLE institute_users ADD COLUMN last_login TEXT")
        if "must_change_password" not in iu_cols:
            conn.execute("ALTER TABLE institute_users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
        if "is_pilot" not in iu_cols:
            conn.execute("ALTER TABLE institute_users ADD COLUMN is_pilot INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS departments (
                dept_code TEXT PRIMARY KEY,
                dept_name TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        for d_code, d_name in (
            ("FE", "First Year Engineering"),
            ("IT", "Information Technology"),
            ("COMPS", "Computer Engineering"),
            ("AIDS", "Artificial Intelligence & Data Science"),
            ("EXTC", "Electronics & Telecommunication Engineering"),
        ):
            conn.execute(
                "INSERT OR IGNORE INTO departments (dept_code, dept_name, is_active, created_at) VALUES (?, ?, 1, ?)",
                (d_code, d_name, now_iso),
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS teacher_subject_assignments (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                dept_code TEXT NOT NULL,
                subject_name TEXT NOT NULL,
                semester TEXT DEFAULT '',
                assigned_by TEXT DEFAULT 'INSTITUTE_ADMIN',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS system_controls (
                control_key TEXT PRIMARY KEY,
                control_value TEXT NOT NULL,
                updated_by TEXT DEFAULT 'SYSTEM',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS department_subjects (
                id TEXT PRIMARY KEY,
                dept_code TEXT NOT NULL,
                year_label TEXT NOT NULL,
                semester TEXT NOT NULL,
                subject_code TEXT,
                subject_name TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                UNIQUE(dept_code, semester, subject_name)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_dept_subjects_dept_sem ON department_subjects(dept_code, semester)"
        )
        subj_cnt_row = conn.execute("SELECT COUNT(*) FROM department_subjects").fetchone()
        if subj_cnt_row is not None and int(subj_cnt_row[0]) == 0:
            for sid, dc, yl, sem, scode, sname in _DEFAULT_CURRICULUM_SUBJECTS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO department_subjects (
                        id, dept_code, year_label, semester, subject_code, subject_name, is_active, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (sid, dc, yl, sem, scode, sname, now_iso),
                )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_login_attempts (
                attempt_key TEXT PRIMARY KEY,
                fail_count INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL DEFAULT 0.0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_stations (
                station_id TEXT PRIMARY KEY,
                operator_username TEXT NOT NULL,
                key_id TEXT NOT NULL UNIQUE,
                mlkem_public_key_b64 TEXT NOT NULL,
                station_auth_pubkey_b64 TEXT NOT NULL DEFAULT '',
                fingerprint_sha256 TEXT NOT NULL DEFAULT '',
                algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
                status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                enrolled_by TEXT NOT NULL DEFAULT 'COE',
                approved_by TEXT NOT NULL DEFAULT '',
                enrolled_at TEXT NOT NULL,
                expires_at TEXT,
                approved_at TEXT,
                rejected_by TEXT NOT NULL DEFAULT '',
                rejected_at TEXT,
                reject_reason TEXT NOT NULL DEFAULT '',
                revoked_by TEXT NOT NULL DEFAULT '',
                revoke_reason TEXT NOT NULL DEFAULT '',
                revoked_at TEXT
            )
            """
        )
        st_cols = {r[1] for r in conn.execute("PRAGMA table_info(print_stations)").fetchall()}
        for col_sql in (
            "ALTER TABLE print_stations ADD COLUMN station_auth_pubkey_b64 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN fingerprint_sha256 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN approved_by TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN expires_at TEXT",
            "ALTER TABLE print_stations ADD COLUMN approved_at TEXT",
            "ALTER TABLE print_stations ADD COLUMN rejected_by TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN rejected_at TEXT",
            "ALTER TABLE print_stations ADD COLUMN reject_reason TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN revoked_by TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN revoke_reason TEXT NOT NULL DEFAULT ''",
        ):
            col_n = col_sql.split("ADD COLUMN ")[1].split()[0]
            if col_n not in st_cols:
                conn.execute(col_sql)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_session_jtis (
                jti TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                family_id TEXT NOT NULL DEFAULT '',
                revoked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_refresh_families (
                family_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                revoked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS active_sessions (
                username TEXT PRIMARY KEY,
                jti TEXT NOT NULL,
                family_id TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT '',
                client_ip TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                logged_in_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS station_challenges (
                nonce TEXT PRIMARY KEY,
                station_id TEXT NOT NULL,
                operator_username TEXT NOT NULL,
                expires_at REAL NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0
            )
            """
        )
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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS operator_violation_state (
                username TEXT PRIMARY KEY,
                violation_count INTEGER NOT NULL DEFAULT 0,
                disabled INTEGER NOT NULL DEFAULT 0,
                last_station_id TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_job_progress (
                job_id TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed_test_previews (
                job_id TEXT PRIMARY KEY,
                consumed_mtime REAL NOT NULL,
                server_created INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS forensic_purge_challenges (
                challenge_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                username TEXT NOT NULL,
                verification_status_filter TEXT NOT NULL DEFAULT '',
                issued_at TEXT NOT NULL,
                expires_at REAL NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_controls (control_key, control_value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
            ("EMERGENCY_PRINT_FREEZE", "false", "SYSTEM", now_iso),
        )
        # Bootstrap Institute Admin account ONLY if no INSTITUTE_ADMIN exists yet AND explicit strong credentials are provided.
        ia_user = os.environ.get("INSTITUTE_ADMIN_USER", "institute_admin").strip().lower() or "institute_admin"
        ia_pwd = (os.environ.get("INSTITUTE_ADMIN_PASSWORD") or "").strip()
        raw_enforce = os.environ.get("ENFORCE_BOOTSTRAP_PASSWORD_CHANGE")
        if raw_enforce is None or not raw_enforce.strip():
            enforce_boot_change = 1 if _sec_cfg.is_production_mode() else 0
        else:
            enforce_boot_change = 1 if raw_enforce.strip().lower() in ("1", "true", "yes") else 0
        pilot_mode_env = os.environ.get("SECURESTAMP_PILOT_MODE", "").strip().lower() in ("1", "true", "yes")
        existing_ia_row = conn.execute(
            "SELECT COUNT(*) FROM institute_users WHERE UPPER(role) = 'INSTITUTE_ADMIN'"
        ).fetchone()
        existing_ia_count = int(existing_ia_row[0]) if existing_ia_row else 0
        if existing_ia_count == 0:
            if (
                ia_pwd
                and len(ia_pwd.strip()) >= 12
                and not _sec_cfg.is_weak_or_placeholder(ia_pwd)
                and ia_user not in ia_pwd.lower()
            ):
                ia_is_pilot = 1 if (pilot_mode_env or "pilot" in ia_user.lower()) else 0
                conn.execute(
                    """
                    INSERT INTO institute_users (
                        user_id, username, full_name, role, department_code, password_hash,
                        is_active, access_valid_from, access_valid_until, token_version, created_by, created_at,
                        must_change_password, is_pilot
                    ) VALUES (?, ?, ?, 'INSTITUTE_ADMIN', 'INSTITUTE', ?, 1, NULL, NULL, 1, 'SYSTEM', ?, ?, ?)
                    """,
                    (
                        f"IA-{uuid.uuid4().hex[:8].upper()}",
                        ia_user,
                        "Institute Administrator",
                        hash_operator_password(ia_pwd),
                        now_iso,
                        enforce_boot_change,
                        ia_is_pilot,
                    ),
                )
            else:
                logger.warning(
                    "No INSTITUTE_ADMIN user bootstrapped: set explicit INSTITUTE_ADMIN_PASSWORD (>= 12 chars) in environment."
                )
        # Bootstrap initial COE account ONLY if no COE exists yet AND explicit strong credentials are provided.
        coe_user = os.environ.get("COE_BOOTSTRAP_USER", "coe_chief").strip().lower() or "coe_chief"
        coe_pwd = (os.environ.get("COE_BOOTSTRAP_PASSWORD") or "").strip()
        if coe_pwd:
            existing_coe_row = conn.execute(
                "SELECT COUNT(*) FROM institute_users WHERE UPPER(role) = 'COE'"
            ).fetchone()
            existing_coe_count = int(existing_coe_row[0]) if existing_coe_row else 0
            if existing_coe_count == 0:
                if (
                    len(coe_pwd.strip()) >= 12
                    and not _sec_cfg.is_weak_or_placeholder(coe_pwd)
                    and coe_user not in coe_pwd.lower()
                ):
                    coe_is_pilot = 1 if (pilot_mode_env or "pilot" in coe_user.lower()) else 0
                    conn.execute(
                        """
                        INSERT INTO institute_users (
                            user_id, username, full_name, role, department_code, password_hash,
                            is_active, access_valid_from, access_valid_until, token_version, created_by, created_at,
                            must_change_password, is_pilot
                        ) VALUES (?, ?, ?, 'COE', 'EXAM_CELL', ?, 1, NULL, NULL, 1, 'SYSTEM', ?, ?, ?)
                        """,
                        (
                            f"COE-{uuid.uuid4().hex[:8].upper()}",
                            coe_user,
                            "Controller of Examinations",
                            hash_operator_password(coe_pwd),
                            now_iso,
                            enforce_boot_change,
                            coe_is_pilot,
                        ),
                    )
                else:
                    logger.warning("Ignoring weak/placeholder COE_BOOTSTRAP_PASSWORD during bootstrap.")
        conn.commit()
    finally:
        conn.close()

