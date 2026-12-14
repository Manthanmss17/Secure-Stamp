"""
Centralized cryptographic & boot-time configuration validator for SecureStamp.
Enforces strict secret separation, minimum key entropy (>= 32 bytes), and
fail-closed rejection of known defaults or placeholder values.
"""

import os
from typing import List

MIN_SECRET_BYTES = 32

KNOWN_WEAK_VALUES = frozenset({
    "1234",
    "admin",
    "admin@2026",
    "password",
    "changeme",
    "secret",
    "default",
    "test",
    "securestamp-job-signing-key-dev-secret-32b",
    "replace-with-shared-64-char-hex-secret",
    "replace-with-64-char-hex-secret",
})

KNOWN_WEAK_PREFIXES = (
    "securestamp-op-",
    "replace-with-",
    "your-",
    "changeme",
)

REQUIRED_SECRET_NAMES = (
    "SESSION_TOKEN_SECRET",
    "JOB_SIGNING_KEY",
    "AUDIT_SIGNING_KEY",
    "FINGERPRINT_HMAC_SECRET",
)


def is_weak_or_placeholder(value: str) -> bool:
    val = (value or "").strip()
    if not val:
        return True
    low = val.lower()
    if low in KNOWN_WEAK_VALUES:
        return True
    return any(low.startswith(prefix) for prefix in KNOWN_WEAK_PREFIXES)


def validate_secret_value(name: str, value: str, min_bytes: int = MIN_SECRET_BYTES) -> str:
    clean = (value or "").strip()
    if not clean:
        raise RuntimeError(f"FATAL: Required secret '{name}' is not configured.")
    if is_weak_or_placeholder(clean):
        raise RuntimeError(
            f"FATAL: Secret '{name}' uses a forbidden default, burned dev key, or placeholder value."
        )
    raw_len = len(clean.encode("utf-8"))
    if raw_len < min_bytes:
        raise RuntimeError(
            f"FATAL: Secret '{name}' must be at least {min_bytes} bytes (got {raw_len} bytes)."
        )
    return clean


def get_session_token_secret() -> str:
    return validate_secret_value("SESSION_TOKEN_SECRET", os.environ.get("SESSION_TOKEN_SECRET", ""))


def get_job_signing_key() -> str:
    return validate_secret_value("JOB_SIGNING_KEY", os.environ.get("JOB_SIGNING_KEY", ""))


def get_audit_signing_key() -> str:
    return validate_secret_value("AUDIT_SIGNING_KEY", os.environ.get("AUDIT_SIGNING_KEY", ""))


def get_fingerprint_hmac_secret() -> bytes:
    return validate_secret_value(
        "FINGERPRINT_HMAC_SECRET",
        os.environ.get("FINGERPRINT_HMAC_SECRET", ""),
    ).encode("utf-8")


def get_cors_allowed_origins() -> List[str]:
    raw = (os.environ.get("CORS_ALLOWED_ORIGINS") or "").strip()
    if raw:
        origins = [o.strip() for o in raw.split(",") if o.strip()]
        if "*" in origins:
            raise RuntimeError("FATAL: Wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS.")
        return origins
    env_mode = (os.environ.get("SECURESTAMP_ENV") or "").strip().lower()
    if env_mode in ("development", "dev", "test"):
        return ["http://localhost:5173", "http://127.0.0.1:5173"]
    return []


def validate_boot_secrets() -> None:
    """Fails closed at server startup if any required secret is missing, weak, or reused."""
    resolved = {}
    for name in REQUIRED_SECRET_NAMES:
        resolved[name] = validate_secret_value(name, os.environ.get(name, ""))

    if len(set(resolved.values())) != len(REQUIRED_SECRET_NAMES):
        raise RuntimeError(
            "FATAL: SESSION_TOKEN_SECRET, JOB_SIGNING_KEY, AUDIT_SIGNING_KEY, and "
            "FINGERPRINT_HMAC_SECRET must be distinct cryptographic secrets."
        )

    for cred_name in ("ADMIN_PASSWORD", "INSTITUTE_ADMIN_PASSWORD"):
        cred_val = (os.environ.get(cred_name) or "").strip()
        if cred_val:
            if is_weak_or_placeholder(cred_val) or len(cred_val) < 12:
                raise RuntimeError(
                    f"FATAL: {cred_name} is weak or uses a forbidden default (minimum 12 characters required)."
                )

    get_cors_allowed_origins()
    from encryption_engine import crypto_core as _cc
    _cc.require_audited_mlkem_backend()
