"""
Shared runtime state & test monkeypatch bridge for SecureStamp.
Allows thin compatibility facade `server.py` to propagate patched globals/hooks
(e.g., VAULT_DB_PATH, _create_supabase_client, validate_vault_stock_for_quota,
_fetch_vault_ciphertext_rows_in_ram, _db_get_operator) to all routers,
repositories, services, and the Windows station agent without stale references.
"""

import logging
import os
import threading
from typing import Any, Callable, Dict, Optional, Tuple

logger = logging.getLogger("securestamp.server")

VAULT_DB_PATH: str = (os.environ.get("VAULT_DB_PATH") or "").strip() or "./vault.db"

_RBAC_SUPABASE_TABLES_MISSING: Dict[str, bool] = {
    "print_operators": False,
    "print_jobs": False,
}
_CLOUD_SYNC_STATE: Dict[str, Any] = {
    "storage_backend": "local_sqlite",
    "sync_error": None,
}

_OPERATOR_VIOLATION_LOCK = threading.Lock()
_OPERATOR_VIOLATION_CACHE: Dict[str, int] = {}

_SUPABASE_SHORT_NOTE_CACHE: Dict[Tuple[int, str], bool] = {}
_EXACT_JOB_PAGES_CACHE: Dict[str, int] = {}

_LIVE_PRINT_LOCK = threading.Lock()
_LIVE_PRINT_PROGRESS: Dict[str, Dict[str, Any]] = {}
_LIVE_ABORT_EVENTS: Dict[str, threading.Event] = {}
_PRINT_JOB_WORKERS: Dict[str, threading.Thread] = {}

_TEST_PREVIEW_LOCK = threading.Lock()
_TEST_PREVIEW_CONSUMED: Dict[str, float] = {}
_SERVER_CREATED_PREVIEW_FILES: set = set()

# Overridable hook callables (default implementations registered by repositories/services)
_default_create_supabase_client: Optional[Callable[[], Any]] = None
_override_create_supabase_client: Optional[Callable[[], Any]] = None

_default_validate_vault_stock_for_quota: Optional[Callable[..., Any]] = None
_override_validate_vault_stock_for_quota: Optional[Callable[..., Any]] = None

_default_fetch_vault_ciphertext_rows_in_ram: Optional[Callable[..., Any]] = None
_override_fetch_vault_ciphertext_rows_in_ram: Optional[Callable[..., Any]] = None

_default_db_get_operator: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None
_override_db_get_operator: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None

_default_get_cloud_sync_status: Optional[Callable[..., Dict[str, Any]]] = None
_override_get_cloud_sync_status: Optional[Callable[..., Dict[str, Any]]] = None


def create_supabase_client() -> Any:
    fn = _override_create_supabase_client or _default_create_supabase_client
    return fn() if fn is not None else None


def get_cloud_sync_status(refresh: bool = False) -> Dict[str, Any]:
    fn = _override_get_cloud_sync_status or _default_get_cloud_sync_status
    return fn(refresh=refresh) if fn is not None else dict(_CLOUD_SYNC_STATE)


def validate_vault_stock_for_quota(quota: Dict[str, int], topics: Optional[Any] = None) -> None:
    fn = _override_validate_vault_stock_for_quota or _default_validate_vault_stock_for_quota
    if fn is not None:
        return fn(quota, topics)
    return None


def fetch_vault_ciphertext_rows_in_ram() -> Any:
    fn = _override_fetch_vault_ciphertext_rows_in_ram or _default_fetch_vault_ciphertext_rows_in_ram
    if fn is not None:
        return fn()
    return []


def db_get_operator(username: str) -> Optional[Dict[str, Any]]:
    fn = _override_db_get_operator or _default_db_get_operator
    if fn is not None:
        return fn(username)
    return None
