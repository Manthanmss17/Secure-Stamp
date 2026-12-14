"""
Station secret loader and production .env hygiene check (P3.b).
Reads secrets from host environment variables, Windows Credential Manager,
or DPAPI-protected blobs via a mockable provider interface, never from .env
in production stations.
"""

import ctypes
from ctypes import wintypes
import logging
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

import security_config as _sec_cfg

logger = logging.getLogger("securestamp.station.secrets")

STATION_SENSITIVE_VAR_NAMES = frozenset({
    "SESSION_TOKEN_SECRET",
    "JOB_SIGNING_KEY",
    "AUDIT_SIGNING_KEY",
    "FINGERPRINT_HMAC_SECRET",
    "SUPABASE_SERVICE_KEY",
    "SUPABASE_KEY",
    "ADMIN_PASSWORD",
    "INSTITUTE_ADMIN_PASSWORD",
    "OPERATOR_KEY_PASSPHRASE",
})

DEFAULT_STATION_DOTENV_DIRS: tuple[str, ...] = (".", "./station_agent")


class MissingStationSecretError(RuntimeError):
    """Raised when a mandatory station secret is missing or fails validation."""


class StationSecretProvider:
    source_name: str = "base"

    def get_secret(self, name: str) -> Optional[str]:
        raise NotImplementedError


class DictSecretProvider(StationSecretProvider):
    """In-memory provider suitable for deterministic tests and dependency injection."""

    def __init__(self, secrets_map: Dict[str, str], source_name: str = "dict") -> None:
        self._map = dict(secrets_map)
        self.source_name = source_name

    def get_secret(self, name: str) -> Optional[str]:
        val = (self._map.get(name) or "").strip()
        return val or None


class EnvSecretProvider(StationSecretProvider):
    source_name = "environment"

    def get_secret(self, name: str) -> Optional[str]:
        val = (os.environ.get(name) or "").strip()
        return val or None


class WindowsCredManagerProvider(StationSecretProvider):
    """Reads `SecureStamp/<NAME>` generic credentials from Windows Credential Manager (mockable)."""

    source_name = "windows_credential_manager"

    def __init__(self, target_prefix: str = "SecureStamp/") -> None:
        self.target_prefix = target_prefix

    def get_secret(self, name: str) -> Optional[str]:
        if os.name != "nt":
            return None
        target = f"{self.target_prefix}{name}"
        try:
            advapi32 = ctypes.windll.advapi32

            class _CREDENTIAL(ctypes.Structure):
                _fields_ = [
                    ("Flags", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                    ("TargetName", wintypes.LPWSTR),
                    ("Comment", wintypes.LPWSTR),
                    ("LastWritten", wintypes.FILETIME),
                    ("CredentialBlobSize", wintypes.DWORD),
                    ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                    ("Persist", wintypes.DWORD),
                    ("AttributeCount", wintypes.DWORD),
                    ("Attributes", ctypes.c_void_p),
                    ("TargetAlias", wintypes.LPWSTR),
                    ("UserName", wintypes.LPWSTR),
                ]

            pcred = ctypes.POINTER(_CREDENTIAL)()
            ok = advapi32.CredReadW(ctypes.c_wchar_p(target), 1, 0, ctypes.byref(pcred))
            if not ok or not pcred:
                return None
            try:
                size = int(pcred.contents.CredentialBlobSize or 0)
                if size <= 0 or not pcred.contents.CredentialBlob:
                    return None
                raw = bytes(ctypes.cast(pcred.contents.CredentialBlob, ctypes.POINTER(ctypes.c_ubyte * size)).contents)
                for enc in ("utf-16-le", "utf-8"):
                    try:
                        text = raw.decode(enc).rstrip("\x00").strip()
                        if text:
                            return text
                    except UnicodeDecodeError:
                        continue
            finally:
                advapi32.CredFree(pcred)
        except Exception as exc:
            logger.debug("Credential Manager lookup skipped for %s: %s", name, exc)
        return None


class DpapiSecretFileProvider(StationSecretProvider):
    """Reads DPAPI-encrypted `<name>.dpapi` blobs on Windows via CryptUnprotectData."""

    source_name = "windows_dpapi"

    def __init__(self, secrets_dir: Optional[str] = None) -> None:
        self.secrets_dir = secrets_dir or os.environ.get("SECURESTAMP_DPAPI_SECRETS_DIR", "")

    def get_secret(self, name: str) -> Optional[str]:
        if os.name != "nt" or not self.secrets_dir:
            return None
        blob_path = Path(self.secrets_dir) / f"{name}.dpapi"
        if not blob_path.is_file():
            return None
        raw = blob_path.read_bytes()
        if not raw:
            return None
        try:
            crypt32 = ctypes.windll.crypt32
            kernel32 = ctypes.windll.kernel32

            class _DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
            in_blob = _DATA_BLOB(len(raw), buf)
            out_blob = _DATA_BLOB()
            if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
                return None
            try:
                out_bytes = bytes(ctypes.cast(out_blob.pbData, ctypes.POINTER(ctypes.c_ubyte * out_blob.cbData)).contents)
                return out_bytes.decode("utf-8").strip() or None
            finally:
                if out_blob.pbData:
                    kernel32.LocalFree(out_blob.pbData)
        except Exception as exc:
            logger.debug("DPAPI unprotect failed for %s: %s", name, exc)
        return None


def default_providers() -> List[StationSecretProvider]:
    return [
        EnvSecretProvider(),
        WindowsCredManagerProvider(),
        DpapiSecretFileProvider(),
    ]


def load_station_secret(
    name: str,
    *,
    required: bool = True,
    providers: Optional[Sequence[StationSecretProvider]] = None,
    min_bytes: int = _sec_cfg.MIN_SECRET_BYTES,
) -> Optional[str]:
    """Load a station secret from configured providers and fail closed when missing or weak."""
    chain = list(providers) if providers is not None else default_providers()
    for provider in chain:
        val = provider.get_secret(name)
        if val:
            try:
                return _sec_cfg.validate_secret_value(name, val, min_bytes=min_bytes)
            except RuntimeError as exc:
                raise MissingStationSecretError(str(exc)) from exc
    if required:
        raise MissingStationSecretError(f"FATAL: Required station secret '{name}' is not provisioned in env, CredMan, or DPAPI.")
    return None


def load_required_station_secrets(
    names: Iterable[str],
    *,
    providers: Optional[Sequence[StationSecretProvider]] = None,
    min_bytes: int = _sec_cfg.MIN_SECRET_BYTES,
) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name in names:
        val = load_station_secret(name, required=True, providers=providers, min_bytes=min_bytes)
        assert val is not None
        out[name] = val
    return out


def detect_station_dotenv_secrets(search_dirs: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Inspect candidate `.env` files on disk for sensitive variable names without exposing values."""
    dirs = list(search_dirs) if search_dirs is not None else list(DEFAULT_STATION_DOTENV_DIRS)
    found_keys: List[str] = []
    scanned_files: List[str] = []
    for d in dirs:
        base = Path(d)
        if not base.is_dir():
            continue
        for fname in (".env", ".env.local", ".env.station"):
            fpath = base / fname
            if not fpath.is_file():
                continue
            scanned_files.append(str(fpath))
            try:
                lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for raw in lines:
                stripped = raw.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                var_name = k.strip().removeprefix("export ").strip()
                var_val = v.strip().strip('"').strip("'")
                if var_name in STATION_SENSITIVE_VAR_NAMES and var_val and var_name not in found_keys:
                    found_keys.append(var_name)
    return {
        "scanned_files": scanned_files,
        "dotenv_secret_keys": sorted(found_keys),
    }


def check_station_secret_hygiene(search_dirs: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """
    Validate station secret custody hygiene.
    In production mode (or production deployment mode), plaintext secrets inside `.env`
    on disk BLOCK printing readiness and cannot be bypassed via SECURESTAMP_ENV=development.
    """
    scan = detect_station_dotenv_secrets(search_dirs=search_dirs)
    is_prod = _sec_cfg.is_station_production_hygiene_enforced()
    if scan["dotenv_secret_keys"]:
        status = "BLOCK" if is_prod else "WARN"
        summary = (
            f"Plaintext secrets ({', '.join(scan['dotenv_secret_keys'])}) found in .env on disk; "
            "move secrets to Windows Credential Manager / host environment."
        )
    else:
        status = "PASS"
        summary = "No plaintext station secrets found in .env files on disk."
    return {
        "status": status,
        "is_production": is_prod,
        "dotenv_secret_keys": scan["dotenv_secret_keys"],
        "scanned_files": scan["scanned_files"],
        "summary": summary,
    }
