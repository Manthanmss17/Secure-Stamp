"""
Offline test isolation helper & socket guard (T-01).
Must be imported BEFORE `server` or any module calling `load_dotenv()`.
"""

import os
import socket
import tempfile
from contextlib import contextmanager
from typing import Dict

TEST_SECRETS: Dict[str, str] = {
    "SUPABASE_URL": "",
    "SUPABASE_KEY": "",
    "SUPABASE_SERVICE_KEY": "",
    "SUPABASE_ANON_KEY": "",
    "SESSION_TOKEN_SECRET": "test-session-secret-0123456789abcdef0123456789abcdef",
    "JOB_SIGNING_KEY": "test-job-signing-key-0123456789abcdef0123456789abcdef",
    "AUDIT_SIGNING_KEY": "test-audit-signing-key-0123456789abcdef0123456789abcdef",
    "FINGERPRINT_HMAC_SECRET": "test-fp-hmac-secret-0123456789abcdef0123456789abcdef",
    "ADMIN_PASSWORD": "TestCoeAdminPass!2026",
    "INSTITUTE_ADMIN_PASSWORD": "TestInstituteAdminPass!2026",
    "INSTITUTE_ADMIN_USER": "institute_admin",
    "ALLOW_TEST_PAPER_PREVIEW": "0",
    "SECURESTAMP_ENV": "test",
}

_SOCKET_GUARD_INSTALLED = False


def _is_loopback_addr(address) -> bool:
    if not isinstance(address, tuple) or not address:
        return False
    host = str(address[0] or "").strip().lower()
    return host in ("127.0.0.1", "::1", "localhost", "")


def install_no_network_guard() -> None:
    """Blocks non-loopback outbound TCP socket connections during offline test runs."""
    global _SOCKET_GUARD_INSTALLED
    if _SOCKET_GUARD_INSTALLED:
        return
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex

    def guarded_connect(self, address):
        if not _is_loopback_addr(address):
            raise RuntimeError(f"Offline test guard blocked outbound socket connect to {address!r}")
        return orig_connect(self, address)

    def guarded_connect_ex(self, address):
        if not _is_loopback_addr(address):
            raise RuntimeError(f"Offline test guard blocked outbound socket connect_ex to {address!r}")
        return orig_connect_ex(self, address)

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    _SOCKET_GUARD_INSTALLED = True


def enforce_offline_env() -> None:
    for k, v in TEST_SECRETS.items():
        os.environ[k] = v
    install_no_network_guard()


@contextmanager
def isolated_storage_context():
    """Redirects all local SQLite/audit/forensic paths to a temporary directory."""
    import audit_log
    import ingestion as ing
    import server
    from backend.app.core import database as _db_mod
    from fingerprinting import fingerprint_registry
    from forensics import upload_handler

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        orig_dsn = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = ""
        _db_mod.get_postgres_pool()
        orig = {
            "srv_db": server.VAULT_DB_PATH,
            "ing_db": ing.VAULT_DB_PATH,
            "audit": audit_log.DEFAULT_AUDIT_LOG_PATH,
            "fp_db": fingerprint_registry.DEFAULT_DB_PATH,
            "fp_stor": fingerprint_registry.LOCAL_FORENSIC_STORAGE_DIR,
            "uh_stor": upload_handler.LOCAL_FORENSIC_STORAGE_DIR,
            "sb": server._create_supabase_client,
            "missing": dict(server._RBAC_SUPABASE_TABLES_MISSING),
        }
        server.VAULT_DB_PATH = os.path.join(tmpdir, "vault.db")
        ing.VAULT_DB_PATH = server.VAULT_DB_PATH
        audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmpdir, "audit.jsonl")
        fingerprint_registry.DEFAULT_DB_PATH = server.VAULT_DB_PATH
        forensic_dir = os.path.join(tmpdir, "forensic_storage")
        os.makedirs(forensic_dir, exist_ok=True)
        fingerprint_registry.LOCAL_FORENSIC_STORAGE_DIR = forensic_dir
        upload_handler.LOCAL_FORENSIC_STORAGE_DIR = forensic_dir
        server._create_supabase_client = lambda: None
        for key in server._RBAC_SUPABASE_TABLES_MISSING:
            server._RBAC_SUPABASE_TABLES_MISSING[key] = True
        try:
            yield tmpdir
        finally:
            if orig_dsn is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = orig_dsn
            _db_mod.get_postgres_pool()
            server.VAULT_DB_PATH = orig["srv_db"]
            ing.VAULT_DB_PATH = orig["ing_db"]
            audit_log.DEFAULT_AUDIT_LOG_PATH = orig["audit"]
            fingerprint_registry.DEFAULT_DB_PATH = orig["fp_db"]
            fingerprint_registry.LOCAL_FORENSIC_STORAGE_DIR = orig["fp_stor"]
            upload_handler.LOCAL_FORENSIC_STORAGE_DIR = orig["uh_stor"]
            server._create_supabase_client = orig["sb"]
            server._RBAC_SUPABASE_TABLES_MISSING.clear()
            server._RBAC_SUPABASE_TABLES_MISSING.update(orig["missing"])


def make_coe_headers(server_mod, username: str = "coe_chief") -> dict:
    """Ensure a per-user COE account exists in isolated DB and return Bearer auth headers."""
    server_mod._ensure_rbac_sqlite_tables()
    existing = server_mod._db_get_institute_user(username)
    tok_ver = int(existing.get("token_version") or 1) if existing else 1
    if existing is None:
        server_mod._db_upsert_institute_user({
            "username": username,
            "full_name": "COE Chief",
            "role": "COE",
            "department_code": "EXAM_CELL",
            "password_hash": server_mod.hash_operator_password("StrongCoePassword!2026"),
            "is_active": True,
            "token_version": 1,
        })
    tok = server_mod.create_role_token(username, "COE", full_name="COE Chief", token_version=tok_ver)
    return {"Authorization": f"Bearer {tok}"}


def store_test_operator_wrapped_key(db_path: str, username: str, sk_buf, password: str) -> dict:
    """Wrap and persist a test station keypair into isolated SQLite print_operators with full K4 kdf_meta."""
    import json as _json
    import sqlite3 as _sq3
    from encryption_engine import crypto_core as _cc

    uname = (username or "").strip().lower()
    wrapped = _cc.wrap_private_key(sk_buf, password, username=uname)
    kdf_meta_str = _json.dumps({
        k: wrapped.get(k) for k in ("kdf", "kdf_params", "version", "key_id", "username") if wrapped.get(k) is not None
    })
    conn = _sq3.connect(db_path)
    try:
        conn.execute(
            "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ?, kdf_meta = ? WHERE username = ?",
            (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"], kdf_meta_str, uname),
        )
        conn.commit()
    finally:
        conn.close()
    return wrapped
