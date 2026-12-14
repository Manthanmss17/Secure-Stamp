"""
Thin backwards-compatible ASGI entrypoint & test hook facade (`uvicorn server:app`).
All route handlers live in `backend/app/api/v1/*`, repositories in
`backend/app/repositories/*`, services in `backend/app/services/*`, and
station-only hardware/GDI printing routes in `station_agent/api.py`.
"""

import sys
import types

from backend.app.core import runtime as rt
from backend.app.main import app  # noqa: F401
from fastapi import HTTPException  # noqa: F401
from backend.app.core.auth import (  # noqa: F401
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    _canonical_role,
    _clear_login_failures,
    _enforce_role_guard,
    _ensure_not_operator_token,
    _resolve_client_ip,
    create_operator_token,
    create_role_token,
    create_station_identity_token,
    decode_operator_token,
    decode_role_token,
    decode_station_identity_token,
    hash_operator_password,
    needs_password_rehash,
    require_authenticated_actor,
    require_coe,
    require_coe_or_teacher,
    require_institute_admin,
    require_operator,
    require_operator_auth_only,
    require_station_approver,
    verify_admin_localhost,
    verify_operator_password,
)
from backend.app.core.schema import _ensure_rbac_sqlite_tables  # noqa: F401
from backend.app.repositories.users_db import (  # noqa: F401
    _create_supabase_client,
    _db_approve_station,
    _db_create_operator,
    _db_deactivate_operator,
    _db_enroll_station_pubkey,
    _db_get_institute_user,
    _db_get_operator,
    _db_get_station_by_id,
    _db_increment_operator_violation,
    _db_list_institute_users,
    _db_list_operators,
    _db_list_stations,
    _db_reactivate_operator,
    _db_revoke_station,
    _db_upsert_institute_user,
    _get_cloud_sync_status,
)
from backend.app.repositories.academic_db import (  # noqa: F401
    _db_create_catalog_subject,
    _db_create_subject_assignment,
    _db_delete_custom_preset,
    _db_get_pattern_by_id,
    _db_get_print_job,
    _db_get_subject_blueprint,
    _db_get_system_control,
    _db_insert_print_job,
    _db_list_all_print_jobs,
    _db_list_catalog_subjects,
    _db_list_departments,
    _db_list_operator_jobs,
    _db_list_presets,
    _db_list_subject_assignments,
    _db_lock_job_for_printing,
    _db_mark_print_job_completed,
    _db_set_system_control,
    _db_update_copies_confirmed,
    _db_update_print_job_assignment,
    _db_upsert_blueprint,
    _db_upsert_department,
    _deserialize_print_job,
    resolve_job_blueprint,
    sync_local_state_to_supabase,
)
from backend.app.services.vault_selection import (  # noqa: F401
    DIFFICULTY_TIERS,
    _decrypt_vault_row_for_operator,
    _fetch_vault_ciphertext_rows_in_ram,
    _is_test_paper_preview_enabled,
    _resolve_safe_out_pdf_path,
    aggregate_inventory_for_topics,
    get_physical_entropy,
    get_vault_topic_difficulty_inventory,
    normalize_difficulty_tier,
    percentages_to_quota,
    resolve_difficulty_quota,
    validate_vault_stock_for_quota,
)
from backend.app.api.v1.health import get_security_logs  # noqa: F401
from backend.app.api.v1.coe import fetch_paper, vault_stats  # noqa: F401


class _RuntimeFacadeModule(types.ModuleType):
    """Forwards runtime hook assignments (e.g. VAULT_DB_PATH, _create_supabase_client) to backend.app.core.runtime."""

    def __getattr__(self, name: str):
        if name == "VAULT_DB_PATH":
            return rt.VAULT_DB_PATH
        if name == "_RBAC_SUPABASE_TABLES_MISSING":
            return rt._RBAC_SUPABASE_TABLES_MISSING
        if name == "_CLOUD_SYNC_STATE":
            return rt._CLOUD_SYNC_STATE
        if name == "_OPERATOR_VIOLATION_CACHE":
            return rt._OPERATOR_VIOLATION_CACHE
        if name == "_EXACT_JOB_PAGES_CACHE":
            return rt._EXACT_JOB_PAGES_CACHE
        if name == "_LIVE_PRINT_PROGRESS":
            return rt._LIVE_PRINT_PROGRESS
        if name == "_LIVE_ABORT_EVENTS":
            return rt._LIVE_ABORT_EVENTS
        if name == "_TEST_PREVIEW_CONSUMED":
            return rt._TEST_PREVIEW_CONSUMED
        if name == "_SERVER_CREATED_PREVIEW_FILES":
            return rt._SERVER_CREATED_PREVIEW_FILES
        if name == "_create_supabase_client":
            return rt._override_create_supabase_client or rt._default_create_supabase_client
        if name == "validate_vault_stock_for_quota":
            return rt._override_validate_vault_stock_for_quota or rt._default_validate_vault_stock_for_quota
        if name == "_fetch_vault_ciphertext_rows_in_ram":
            return rt._override_fetch_vault_ciphertext_rows_in_ram or rt._default_fetch_vault_ciphertext_rows_in_ram
        if name == "_db_get_operator":
            return rt._override_db_get_operator or rt._default_db_get_operator
        if name == "_get_cloud_sync_status":
            return rt._override_get_cloud_sync_status or rt._default_get_cloud_sync_status
        raise AttributeError(f"module 'server' has no attribute {name!r}")

    def __setattr__(self, name: str, value) -> None:
        if name == "VAULT_DB_PATH":
            rt.VAULT_DB_PATH = value
        elif name == "_create_supabase_client":
            rt._override_create_supabase_client = None if value is rt._default_create_supabase_client else value
        elif name == "validate_vault_stock_for_quota":
            rt._override_validate_vault_stock_for_quota = (
                None if value is rt._default_validate_vault_stock_for_quota else value
            )
        elif name == "_fetch_vault_ciphertext_rows_in_ram":
            rt._override_fetch_vault_ciphertext_rows_in_ram = (
                None if value is rt._default_fetch_vault_ciphertext_rows_in_ram else value
            )
        elif name == "_db_get_operator":
            rt._override_db_get_operator = None if value is rt._default_db_get_operator else value
        elif name == "_get_cloud_sync_status":
            rt._override_get_cloud_sync_status = None if value is rt._default_get_cloud_sync_status else value
        elif name == "_RBAC_SUPABASE_TABLES_MISSING":
            rt._RBAC_SUPABASE_TABLES_MISSING = value
        elif name == "_OPERATOR_VIOLATION_CACHE":
            rt._OPERATOR_VIOLATION_CACHE = value
        elif name == "_EXACT_JOB_PAGES_CACHE":
            rt._EXACT_JOB_PAGES_CACHE = value
        elif name == "_TEST_PREVIEW_CONSUMED":
            rt._TEST_PREVIEW_CONSUMED = value
        else:
            super().__setattr__(name, value)
            return
        return

    def __delattr__(self, name: str) -> None:
        if name == "VAULT_DB_PATH":
            rt.VAULT_DB_PATH = "./vault.db"
        elif name == "_create_supabase_client":
            rt._override_create_supabase_client = None
        elif name == "validate_vault_stock_for_quota":
            rt._override_validate_vault_stock_for_quota = None
        elif name == "_fetch_vault_ciphertext_rows_in_ram":
            rt._override_fetch_vault_ciphertext_rows_in_ram = None
        elif name == "_db_get_operator":
            rt._override_db_get_operator = None
        elif name == "_get_cloud_sync_status":
            rt._override_get_cloud_sync_status = None
        else:
            super().__delattr__(name)
            return
        return


# Preserve hook globals while binding dynamic proxy
_mod = sys.modules[__name__]
if not isinstance(_mod, _RuntimeFacadeModule):
    _mod.__class__ = _RuntimeFacadeModule
    # Ensure overridden attributes don't shadow __getattr__
    for _hook in (
        "_create_supabase_client",
        "validate_vault_stock_for_quota",
        "_fetch_vault_ciphertext_rows_in_ram",
        "_db_get_operator",
        "_get_cloud_sync_status",
    ):
        if _hook in _mod.__dict__:
            del _mod.__dict__[_hook]
