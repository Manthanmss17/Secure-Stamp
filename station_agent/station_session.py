"""
station_agent/station_session.py
Station-local key generation, outside-repo storage, and RAM-only unlock/lock
lifecycle with idle-timeout scrubbing (default 15 minutes = 900s).

Security guarantees:
- Private keys NEVER leave the station or enter responses/logs/WebStorage.
- Unlocked ML-KEM-768 and Ed25519 key material is held in mutable `bytearray`
  buffers inside process RAM only and zero-wiped (`0x00`) on explicit lock,
  logout, operator mismatch, or idle timeout expiry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import stat
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException

from encryption_engine import crypto_core
from station_agent import station_keystore

logger = logging.getLogger("station_agent.session")

REPO_ROOT = Path(__file__).resolve().parents[1]
_SAFE_STATION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")

_SESSION_LOCK = threading.Lock()
_RAM_SESSION: Dict[str, Any] = {
    "unlocked": False,
    "station_id": "",
    "operator_username": "",
    "key_id": "",
    "fingerprint_sha256": "",
    "mlkem_sk_buf": None,
    "ed25519_seed_buf": None,
    "unlocked_at": 0.0,
    "last_active_at": 0.0,
}


def get_idle_timeout_seconds() -> int:
    raw = str(os.environ.get("STATION_UNLOCK_IDLE_SECONDS", "900") or "900").strip()
    try:
        val = int(float(raw))
        return max(1, val)
    except ValueError:
        return 900


def _assert_outside_repo(target_dir: Path) -> Path:
    res = target_dir.resolve()
    try:
        res.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return res
    raise HTTPException(
        status_code=400,
        detail="Security violation: Station keys cannot be stored inside the repository folder.",
    )


def get_station_key_dir() -> Path:
    env_dir = (os.environ.get("SECURESTAMP_STATION_KEY_DIR") or "").strip()
    if env_dir:
        return _assert_outside_repo(Path(env_dir))
    local_app = (os.environ.get("LOCALAPPDATA") or "").strip()
    if local_app:
        return _assert_outside_repo(Path(local_app) / "SecureStamp" / "station_keys")
    return _assert_outside_repo(Path.home() / ".securestamp" / "station_keys")


def _scrub_ram_session_locked() -> None:
    ml_buf = _RAM_SESSION.get("mlkem_sk_buf")
    if isinstance(ml_buf, bytearray):
        crypto_core.scrub_bytearray(ml_buf)
    ed_buf = _RAM_SESSION.get("ed25519_seed_buf")
    if isinstance(ed_buf, bytearray):
        crypto_core.scrub_bytearray(ed_buf)
    _RAM_SESSION.update({
        "unlocked": False,
        "station_id": "",
        "operator_username": "",
        "key_id": "",
        "fingerprint_sha256": "",
        "mlkem_sk_buf": None,
        "ed25519_seed_buf": None,
        "unlocked_at": 0.0,
        "last_active_at": 0.0,
    })


def lock_station_session() -> None:
    """Immediately zero-wipe unlocked station secret keys from process RAM."""
    with _SESSION_LOCK:
        _scrub_ram_session_locked()


def _expire_if_idle_locked() -> bool:
    if not _RAM_SESSION["unlocked"]:
        return True
    idle_limit = get_idle_timeout_seconds()
    elapsed = time.monotonic() - float(_RAM_SESSION.get("last_active_at") or 0.0)
    if elapsed >= idle_limit:
        _scrub_ram_session_locked()
        return True
    return False


def _find_station_files(
    operator_username: Optional[str] = None,
    station_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    key_dir = get_station_key_dir()
    if not key_dir.is_dir():
        return None
    req_sid = (station_id or "").strip().lower()
    req_op = (operator_username or "").strip().lower()

    candidates = sorted(key_dir.glob("*_public.json"))
    chosen_pub: Optional[Dict[str, Any]] = None
    chosen_sid = ""
    for pub_file in candidates:
        try:
            doc = json.loads(pub_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        doc_sid = str(doc.get("station_id") or "").strip().lower()
        doc_op = str(doc.get("operator_username") or "").strip().lower()
        if req_sid and doc_sid != req_sid:
            continue
        if req_op and doc_op != req_op:
            continue
        mlkem_p = key_dir / f"{doc_sid}_mlkem_keystore.json"
        ed_p = key_dir / f"{doc_sid}_ed25519.pem"
        if mlkem_p.is_file() and ed_p.is_file():
            chosen_pub = doc
            chosen_sid = doc_sid
            break

    if chosen_pub is None and req_op and not req_sid:
        # Check if any file exists even for another station if req_op matches
        return None
    if chosen_pub is None:
        return None

    return {
        "public": chosen_pub,
        "station_id": chosen_sid,
        "mlkem_keystore_path": str(key_dir / f"{chosen_sid}_mlkem_keystore.json"),
        "ed25519_key_path": str(key_dir / f"{chosen_sid}_ed25519.pem"),
        "public_bundle_path": str(key_dir / f"{chosen_sid}_public.json"),
    }


def setup_local_station_keys(
    *,
    station_id: str,
    operator_username: str,
    passphrase: str,
    force: bool = False,
) -> Dict[str, Any]:
    """Generate ML-KEM-768 + Ed25519 keypairs on disk outside repo and return public bundle ONLY."""
    sid = (station_id or "").strip().lower()
    op = (operator_username or "").strip().lower()
    if not sid or not _SAFE_STATION_ID_RE.match(sid):
        raise HTTPException(
            status_code=400,
            detail="station_id must be 2-63 lowercase letters, digits, dots, underscores, or hyphens.",
        )
    if len(passphrase or "") < 8:
        raise HTTPException(
            status_code=400,
            detail="Station passphrase must be at least 8 characters.",
        )

    key_dir = get_station_key_dir()
    key_dir.mkdir(parents=True, exist_ok=True)
    mlkem_path = key_dir / f"{sid}_mlkem_keystore.json"
    ed_pem_path = key_dir / f"{sid}_ed25519.pem"
    pub_bundle_path = key_dir / f"{sid}_public.json"

    if not force:
        for p in (mlkem_path, ed_pem_path, pub_bundle_path):
            if p.exists():
                raise HTTPException(
                    status_code=409,
                    detail=f"Station keys for '{sid}' already exist locally. Enable overwrite to rotate.",
                )

    lock_station_session()

    pub_rec = station_keystore.enroll_local_station_keypair(
        keystore_path=str(mlkem_path),
        username=op,
        passphrase=passphrase,
        station_id=sid,
        force=force,
    )
    pk_bytes = base64.b64decode(pub_rec["mlkem_public_key_b64"])
    fp_sha256 = hashlib.sha256(pk_bytes).hexdigest()

    ed_priv = Ed25519PrivateKey.generate()
    ed_pub_raw = ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ed_pub_b64 = base64.b64encode(ed_pub_raw).decode("ascii")
    pem_bytes = ed_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    ed_pem_path.write_bytes(pem_bytes)
    try:
        os.chmod(ed_pem_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass

    public_bundle = {
        "station_id": sid,
        "operator_username": op,
        "key_id": pub_rec["key_id"],
        "algo": pub_rec["algo"],
        "mlkem_public_key_b64": pub_rec["mlkem_public_key_b64"],
        "station_auth_pubkey_b64": ed_pub_b64,
        "fingerprint_sha256": fp_sha256,
    }
    pub_bundle_path.write_text(json.dumps(public_bundle, indent=2), encoding="utf-8")

    return {
        "status": "SUCCESS",
        "station_configured": True,
        "unlocked": False,
        "idle_timeout_seconds": get_idle_timeout_seconds(),
        "seconds_remaining": 0,
        **public_bundle,
        "public_bundle": public_bundle,
    }


def unlock_station_session(
    *,
    operator_username: str,
    passphrase: str,
    station_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Decrypt local station private keys into mutable RAM bytearrays for this operator session."""
    op = (operator_username or "").strip().lower()
    if not passphrase:
        raise HTTPException(status_code=400, detail="Station passphrase is required to unlock.")

    art = _find_station_files(operator_username=op, station_id=station_id)
    if art is None:
        raise HTTPException(
            status_code=404,
            detail="No local station keypair configured for this operator on this PC. Open 'Set Up This Station' first.",
        )

    pub = art["public"]
    mlkem_sk_buf: Optional[bytearray] = None
    ed_seed_buf: Optional[bytearray] = None
    try:
        _sid, mlkem_sk_buf = station_keystore.unlock_station_secret_key(
            art["mlkem_keystore_path"],
            op,
            passphrase,
        )
        pem_raw = Path(art["ed25519_key_path"]).read_bytes()
        ed_priv = serialization.load_pem_private_key(pem_raw, password=passphrase.encode("utf-8"))
        if not isinstance(ed_priv, Ed25519PrivateKey):
            raise ValueError("Invalid Ed25519 key format.")
        ed_seed = ed_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        ed_seed_buf = bytearray(ed_seed)
    except (InvalidTag, ValueError, TypeError, KeyError):
        if isinstance(mlkem_sk_buf, bytearray):
            crypto_core.scrub_bytearray(mlkem_sk_buf)
        if isinstance(ed_seed_buf, bytearray):
            crypto_core.scrub_bytearray(ed_seed_buf)
        raise HTTPException(status_code=401, detail="Invalid station passphrase or operator mismatch.")

    now_mono = time.monotonic()
    idle_secs = get_idle_timeout_seconds()
    with _SESSION_LOCK:
        _scrub_ram_session_locked()
        _RAM_SESSION.update({
            "unlocked": True,
            "station_id": art["station_id"],
            "operator_username": op,
            "key_id": str(pub.get("key_id") or ""),
            "fingerprint_sha256": str(pub.get("fingerprint_sha256") or ""),
            "mlkem_sk_buf": mlkem_sk_buf,
            "ed25519_seed_buf": ed_seed_buf,
            "unlocked_at": now_mono,
            "last_active_at": now_mono,
        })

    return {
        "status": "UNLOCKED",
        "unlocked": True,
        "station_id": art["station_id"],
        "fingerprint_sha256": str(pub.get("fingerprint_sha256") or ""),
        "idle_timeout_seconds": idle_secs,
        "expires_in_seconds": idle_secs,
    }


def get_local_station_info(operator_username: str) -> Dict[str, Any]:
    """Return non-secret station identity metadata and live lock/idle status."""
    op = (operator_username or "").strip().lower()
    art = _find_station_files(operator_username=op)
    idle_secs = get_idle_timeout_seconds()

    with _SESSION_LOCK:
        expired = _expire_if_idle_locked()
        if not expired and _RAM_SESSION.get("operator_username") == op:
            elapsed = time.monotonic() - float(_RAM_SESSION.get("last_active_at") or 0.0)
            rem = max(0, int(idle_secs - elapsed))
            unlocked = True
        else:
            unlocked = False
            rem = 0

    if art is None:
        return {
            "station_configured": False,
            "unlocked": False,
            "idle_timeout_seconds": idle_secs,
            "seconds_remaining": 0,
            "station_id": "",
            "operator_username": op,
            "key_id": "",
            "fingerprint_sha256": "",
            "mlkem_public_key_b64": "",
            "station_auth_pubkey_b64": "",
            "public_bundle": None,
        }

    pub = art["public"]
    return {
        "station_configured": True,
        "unlocked": unlocked,
        "idle_timeout_seconds": idle_secs,
        "seconds_remaining": rem,
        "station_id": pub["station_id"],
        "operator_username": pub["operator_username"],
        "key_id": pub.get("key_id", ""),
        "algo": pub.get("algo", crypto_core.ALGO_IDENTIFIER),
        "fingerprint_sha256": pub.get("fingerprint_sha256", ""),
        "mlkem_public_key_b64": pub.get("mlkem_public_key_b64", ""),
        "station_auth_pubkey_b64": pub.get("station_auth_pubkey_b64", ""),
        "public_bundle": pub,
    }


def sign_station_challenge_from_ram(
    *,
    operator_username: str,
    station_id: str,
    nonce: str,
) -> Dict[str, Any]:
    """Sign server station-challenge nonce using unlocked RAM Ed25519 key."""
    op = (operator_username or "").strip().lower()
    sid = (station_id or "").strip().lower()
    clean_nonce = (nonce or "").strip()
    if not sid or not clean_nonce:
        raise HTTPException(status_code=400, detail="station_id and nonce are required.")

    with _SESSION_LOCK:
        if _expire_if_idle_locked():
            raise HTTPException(
                status_code=423,
                detail="Station keystore is locked or timed out. Unlock your station before requesting jobs or printing.",
            )
        if _RAM_SESSION.get("operator_username") != op:
            raise HTTPException(
                status_code=423,
                detail="Station keystore is unlocked for a different operator. Unlock with your own operator session.",
            )
        if _RAM_SESSION.get("station_id") != sid:
            raise HTTPException(
                status_code=403,
                detail=f"Requested station '{sid}' does not match active unlocked station '{_RAM_SESSION.get('station_id')}'.",
            )
        seed_buf = _RAM_SESSION.get("ed25519_seed_buf")
        if not isinstance(seed_buf, bytearray) or len(seed_buf) != 32:
            raise HTTPException(status_code=423, detail="Station Ed25519 identity key is locked.")
        ed_priv = Ed25519PrivateKey.from_private_bytes(bytes(seed_buf))
        sig_hex = ed_priv.sign(f"{sid}|{clean_nonce}|{op}".encode("utf-8")).hex()
        _RAM_SESSION["last_active_at"] = time.monotonic()

    header_json = json.dumps({"station_id": sid, "nonce": clean_nonce, "sig_hex": sig_hex})
    return {
        "status": "SIGNED",
        "station_id": sid,
        "nonce": clean_nonce,
        "sig_hex": sig_hex,
        "assertion_header": header_json,
    }


def copy_unlocked_mlkem_sk_for_operator(
    operator_username: str,
    station_id: Optional[str] = None,
) -> Optional[Tuple[str, bytearray]]:
    """Return a mutable copy of unlocked ML-KEM-768 SK (caller MUST scrub in finally:)."""
    op = (operator_username or "").strip().lower()
    req_sid = (station_id or "").strip().lower()
    with _SESSION_LOCK:
        if _expire_if_idle_locked():
            return None
        if _RAM_SESSION.get("operator_username") != op:
            return None
        active_sid = str(_RAM_SESSION.get("station_id") or "")
        if req_sid and active_sid != req_sid:
            return None
        sk_buf = _RAM_SESSION.get("mlkem_sk_buf")
        if not isinstance(sk_buf, bytearray) or not sk_buf:
            return None
        _RAM_SESSION["last_active_at"] = time.monotonic()
        return active_sid, bytearray(sk_buf)
