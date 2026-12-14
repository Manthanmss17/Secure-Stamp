"""
Module: crypto_core.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: Cryptographic primitives for ML-KEM-768 + AES-256-GCM authenticated encryption
      and D1(B) multi-recipient station envelopes.

Memory-hygiene note (K5): Python ``bytes`` objects and ``kyber_py`` internals create
immutable heap copies during encapsulation/decapsulation, so callers must treat
scrubbing (`scrub_bytearray`) as best-effort for mutable buffers rather than
claiming complete physical RAM erasure when running the pure-Python backend.
"""

import os
import gc
import json
import base64
import hashlib
import logging
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

try:
    import oqs as _oqs  # type: ignore
    _HAS_LIBOQS = True
except ImportError:
    _oqs = None
    _HAS_LIBOQS = False

from kyber_py.ml_kem import ML_KEM_768

logger = logging.getLogger("encryption_engine.crypto_core")

ALGO_IDENTIFIER = "ML-KEM-768+AES-256-GCM"
HYBRID_ALGO_IDENTIFIER = "ML-KEM-768+X25519+AES-256-GCM"
HKDF_INFO = b"exam-vault-dek-v1"
ENVELOPE_HKDF_PREFIX = b"securestamp-d1b-envelope-v1|"

MLKEM768_PK_LEN = 1184
MLKEM768_SK_LEN = 2400
MLKEM768_CT_LEN = 1088
MLKEM768_SS_LEN = 32
X25519_KEY_LEN = 32
AESGCM_NONCE_LEN = 12
DEK_LEN = 32

MLKEM_BACKEND = "liboqs" if _HAS_LIBOQS else "kyber_py"
MLKEM_IS_CONSTANT_TIME = bool(_HAS_LIBOQS)
AAD_V1_SUNSET_DATE = "2027-06-30"
PINNED_FIPS203_MLKEM768_KAT = {
    "d_hex": "00" * 32,
    "z_hex": "00" * 32,
    "m_hex": "11" * 32,
    "ek_sha256": "f95c185fe5b2335d2fc938dd889c6425944acd74376b6952bf1130f720f6ba99",
    "ct_sha256": "0c8d76057b506649c23cce317d0deb0ccb1c5b8f16737d5c3a365ffdcac252b0",
    "ss_hex": "135674d5ad623c67ea305b2d40ffb54eaeea5d56f21b1a6c8ba31518f9dabacc",
}


def require_audited_mlkem_backend() -> str:
    """
    Fail closed in production-safe mode (including unset/empty/typoed SECURESTAMP_ENV)
    if an audited constant-time ML-KEM backend (liboqs) is unavailable.
    Pure-Python kyber_py fallback is allowed strictly when SECURESTAMP_ENV is explicitly
    'development', 'dev', or 'test'.
    """
    import security_config as _sec_cfg

    env_mode = _sec_cfg.get_env_mode() or "unset"
    if _HAS_LIBOQS:
        logger.info("ML-KEM-768 backend active: liboqs (constant_time=True, env=%s)", env_mode)
        return "liboqs"
    if _sec_cfg.is_production_mode():
        raise RuntimeError(
            "FATAL (B1.1): Audited constant-time ML-KEM backend (liboqs / liboqs-python==0.12.0) is required "
            "unless SECURESTAMP_ENV is explicitly 'development' or 'test'. "
            "Install liboqs 0.12.0 + liboqs-python==0.12.0 and verify SHA-256 checksums per docs/RUNBOOK.md Section 7. "
            "Pure-Python kyber_py fallback is forbidden in production."
        )
    allow_fallback = os.environ.get("ALLOW_UNAUDITED_KYBER_PY", "").strip() == "1" or env_mode in ("test", "development", "dev")
    if not allow_fallback:
        raise RuntimeError(
            "FATAL (B1.1): liboqs not installed and ALLOW_UNAUDITED_KYBER_PY=1 not set for non-production mode."
        )
    logger.warning("ML-KEM-768 non-production fallback active: kyber_py (constant_time=False, env=%s)", env_mode)
    return "kyber_py"

_ARGON2_MEMORY_COST = 65536
_ARGON2_TIME_COST = 3
_ARGON2_PARALLELISM = 1
_LEGACY_PBKDF2_ITERATIONS = 600_000
_LEGACY_WRAP_AAD = b"securestamp-mlkem768-wrap-v1"


def scrub_bytearray(buf: Any) -> None:
    """Best-effort overwrite of mutable bytearray/memoryview buffers with zero bytes."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _b64decode_strict(val: Any, expected_len: Optional[int] = None, label: str = "field") -> bytes:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Missing or invalid base64 {label}.")
    try:
        raw = base64.b64decode(val.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 encoding for {label}: {exc}") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Invalid {label} byte length: expected {expected_len}, got {len(raw)}.")
    return raw


def _validate_mlkem_pk(pk: Union[bytes, bytearray]) -> bytes:
    pk_b = bytes(pk)
    if len(pk_b) != MLKEM768_PK_LEN:
        raise ValueError(f"Invalid ML-KEM-768 public key length: expected {MLKEM768_PK_LEN}, got {len(pk_b)}.")
    return pk_b


def _validate_mlkem_sk(sk: Union[bytes, bytearray]) -> bytes:
    sk_b = bytes(sk)
    if len(sk_b) != MLKEM768_SK_LEN:
        raise ValueError(f"Invalid ML-KEM-768 secret key length: expected {MLKEM768_SK_LEN}, got {len(sk_b)}.")
    return sk_b


def _validate_mlkem_ct(ct: Union[bytes, bytearray]) -> bytes:
    ct_b = bytes(ct)
    if len(ct_b) != MLKEM768_CT_LEN:
        raise ValueError(f"Invalid ML-KEM-768 ciphertext length: expected {MLKEM768_CT_LEN}, got {len(ct_b)}.")
    return ct_b


def mlkem_keygen() -> Tuple[bytes, bytearray]:
    """Generate an ML-KEM-768 keypair via liboqs (if installed) or kyber_py fallback."""
    if _HAS_LIBOQS:
        with _oqs.KeyEncapsulation("ML-KEM-768") as kem:
            pk = kem.generate_keypair()
            sk = bytearray(kem.export_secret_key())
            return bytes(pk), sk
    pk, sk = ML_KEM_768.keygen()
    return _validate_mlkem_pk(pk), bytearray(_validate_mlkem_sk(sk))


def mlkem_encaps(pk: Union[bytes, bytearray]) -> Tuple[bytes, bytearray]:
    """Encapsulate a 32-byte shared secret against an ML-KEM-768 public key."""
    pk_b = _validate_mlkem_pk(pk)
    if _HAS_LIBOQS:
        with _oqs.KeyEncapsulation("ML-KEM-768") as kem:
            ct, ss = kem.encap_secret(pk_b)
            return _validate_mlkem_ct(ct), bytearray(ss)
    ss, ct = ML_KEM_768.encaps(pk_b)
    return _validate_mlkem_ct(ct), bytearray(ss)


def mlkem_decaps(sk: Union[bytes, bytearray], kem_ct: Union[bytes, bytearray]) -> bytearray:
    """Decapsulate a 32-byte shared secret using an ML-KEM-768 secret key."""
    sk_b = _validate_mlkem_sk(sk)
    ct_b = _validate_mlkem_ct(kem_ct)
    if _HAS_LIBOQS:
        with _oqs.KeyEncapsulation("ML-KEM-768", secret_key=sk_b) as kem:
            ss = kem.decap_secret(ct_b)
            return bytearray(ss)
    return bytearray(ML_KEM_768.decaps(sk_b, ct_b))


def build_question_aad_v1(qid: Any, topic: Any, difficulty: Any) -> bytes:
    return f"{qid}|{topic}|{difficulty}".encode("utf-8")


def build_question_aad_v2(
    qid: Any,
    topic: Any,
    difficulty: Any,
    algo: str = ALGO_IDENTIFIER,
) -> bytes:
    """Canonical unambiguous JSON AAD binding version, algorithm, and question metadata."""
    return json.dumps(
        {
            "v": 2,
            "algo": str(algo),
            "qid": str(qid),
            "topic": str(topic),
            "difficulty": str(difficulty),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _build_envelope_wrap_aad(question_aad: bytes, station_id: str, key_id: str) -> bytes:
    return question_aad + b"|" + json.dumps(
        {"sid": str(station_id or "").strip().lower(), "key_id": str(key_id or "").strip()},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _extract_aad_for_record(
    record: Dict[str, Any],
    *,
    allow_legacy_v1: bool = False,
) -> Tuple[bytes, int]:
    raw_ver = record.get("aad_version")
    aad_version = int(raw_ver) if raw_ver is not None else 1
    qid = record["qid"]
    topic = str(record["topic"])
    difficulty = str(record["difficulty"])
    algo = str(record.get("algo") or ALGO_IDENTIFIER)
    has_envelopes = isinstance(record.get("envelopes"), dict) and bool(record.get("envelopes"))
    if aad_version >= 2:
        return build_question_aad_v2(qid, topic, difficulty, algo=algo), aad_version
    if has_envelopes:
        raise ValueError("AAD v1 downgrade blocked: multi-recipient D1(B) records strictly require aad_version >= 2.")
    if not allow_legacy_v1:
        raise ValueError(
            f"AAD v1 runtime decryption disabled (allow_legacy_v1=True migration only; sunset {AAD_V1_SUNSET_DATE})."
        )
    return build_question_aad_v1(qid, topic, difficulty), 1


def compute_station_key_id(pk: Union[bytes, bytearray]) -> str:
    pk_b = _validate_mlkem_pk(pk)
    return "STA-" + hashlib.sha256(pk_b).hexdigest()[:12].upper()


def _derive_envelope_kek(
    shared_secret: bytearray,
    station_id: str,
    x25519_ss: Optional[bytearray] = None,
) -> bytearray:
    ikm = bytearray(shared_secret)
    if x25519_ss is not None:
        ikm.extend(x25519_ss)
    try:
        info = ENVELOPE_HKDF_PREFIX + str(station_id).strip().lower().encode("utf-8")
        return bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=info,
            ).derive(bytes(ikm))
        )
    finally:
        scrub_bytearray(ikm)


def generate_station_keypair(
    username: str,
    passphrase: str,
    station_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Generate an ML-KEM-768 station keypair locally:
      - Returns ``(public_record, wrapped_sk_bundle)``.
      - Private key never leaves the station in plaintext.
    """
    if not passphrase or not isinstance(passphrase, str):
        raise ValueError("Passphrase is required to protect station private key.")
    uname = (username or "").strip().lower()
    pk, sk_buf = mlkem_keygen()
    try:
        key_id = compute_station_key_id(pk)
        eff_station_id = (station_id or uname or key_id).strip().lower()
        wrapped_sk = wrap_private_key(sk_buf, passphrase, username=uname, key_id=key_id)
        pub_rec = {
            "station_id": eff_station_id,
            "operator_username": uname,
            "key_id": key_id,
            "algo": ALGO_IDENTIFIER,
            "mlkem_public_key_b64": base64.b64encode(pk).decode("ascii"),
        }
        return pub_rec, wrapped_sk
    finally:
        scrub_bytearray(sk_buf)
        del sk_buf
        gc.collect()


def encrypt_question(record: Dict[str, Any], pk: bytes) -> Dict[str, Any]:
    """
    Single-recipient ML-KEM-768 + AES-256-GCM encryption (AAD v2).
    For D1(B) multi-recipient station envelopes, prefer ``encrypt_question_for_recipients``.
    """
    pk_b = _validate_mlkem_pk(pk)
    qid = record["qid"]
    topic = str(record["topic"])
    difficulty = str(record["difficulty"])
    text = str(record["text"])
    algo = ALGO_IDENTIFIER

    aad = build_question_aad_v2(qid, topic, difficulty, algo=algo)
    kem_ct, ss_buf = mlkem_encaps(pk_b)
    dek_buf: Optional[bytearray] = None
    try:
        dek_buf = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=DEK_LEN,
                salt=None,
                info=HKDF_INFO,
            ).derive(bytes(ss_buf))
        )
        nonce = os.urandom(AESGCM_NONCE_LEN)
        aesgcm = AESGCM(bytes(dek_buf))
        aes_ct = aesgcm.encrypt(nonce, text.encode("utf-8"), aad)
        return {
            "qid": int(qid) if str(qid).isdigit() else qid,
            "topic": topic,
            "difficulty": difficulty,
            "algo": algo,
            "aad_version": 2,
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "aes_ct": base64.b64encode(aes_ct).decode("ascii"),
        }
    finally:
        scrub_bytearray(ss_buf)
        scrub_bytearray(dek_buf)
        del ss_buf, dek_buf
        gc.collect()


def encrypt_question_for_recipients(
    record: Dict[str, Any],
    recipients: Dict[str, Union[bytes, bytearray]],
    *,
    x25519_recipients: Optional[Dict[str, Union[bytes, bytearray]]] = None,
) -> Dict[str, Any]:
    """
    D1(B) multi-recipient envelope encryption:
      1. Encrypts plaintext once under a fresh random 256-bit DEK with canonical AAD v2.
      2. Wraps DEK independently for each authorized print station public key.
    """
    if not recipients:
        raise ValueError("At least one authorized print station public key is required for encryption.")

    qid = record["qid"]
    topic = str(record["topic"])
    difficulty = str(record["difficulty"])
    text = str(record["text"])
    has_x25519 = bool(x25519_recipients and set(recipients.keys()).issubset(x25519_recipients.keys()))
    algo = HYBRID_ALGO_IDENTIFIER if has_x25519 else ALGO_IDENTIFIER
    aad = build_question_aad_v2(qid, topic, difficulty, algo=algo)

    dek_buf = bytearray(os.urandom(DEK_LEN))
    envelopes: Dict[str, Dict[str, Any]] = {}
    first_kem_ct = ""

    try:
        nonce = os.urandom(AESGCM_NONCE_LEN)
        aes_ct = AESGCM(bytes(dek_buf)).encrypt(nonce, text.encode("utf-8"), aad)

        for raw_sid, raw_pk in recipients.items():
            sid = str(raw_sid).strip().lower()
            if not sid:
                raise ValueError("Empty recipient station_id.")
            pk_b = _validate_mlkem_pk(raw_pk)
            kem_ct, ss_buf = mlkem_encaps(pk_b)
            x_ss_buf: Optional[bytearray] = None
            x_eph_pub_b64: Optional[str] = None
            kek_buf: Optional[bytearray] = None
            try:
                if has_x25519 and x25519_recipients is not None:
                    peer_x_bytes = bytes(x25519_recipients[raw_sid])
                    if len(peer_x_bytes) != X25519_KEY_LEN:
                        raise ValueError(f"Invalid X25519 public key length for {sid}.")
                    peer_x = x25519.X25519PublicKey.from_public_bytes(peer_x_bytes)
                    eph_priv = x25519.X25519PrivateKey.generate()
                    x_ss_buf = bytearray(eph_priv.exchange(peer_x))
                    x_eph_pub_b64 = base64.b64encode(
                        eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                    ).decode("ascii")

                kid = compute_station_key_id(pk_b)
                kek_buf = _derive_envelope_kek(ss_buf, sid, x25519_ss=x_ss_buf)
                wrap_nonce = os.urandom(AESGCM_NONCE_LEN)
                wrap_aad = _build_envelope_wrap_aad(aad, sid, kid)
                wrapped_dek = AESGCM(bytes(kek_buf)).encrypt(wrap_nonce, bytes(dek_buf), wrap_aad)
                kem_ct_b64 = base64.b64encode(kem_ct).decode("ascii")
                if not first_kem_ct:
                    first_kem_ct = kem_ct_b64
                env_entry: Dict[str, Any] = {
                    "key_id": kid,
                    "kem_ct": kem_ct_b64,
                    "wrapped_dek_nonce": base64.b64encode(wrap_nonce).decode("ascii"),
                    "wrapped_dek_ct": base64.b64encode(wrapped_dek).decode("ascii"),
                }
                if x_eph_pub_b64 is not None:
                    env_entry["x25519_eph_pk"] = x_eph_pub_b64
                envelopes[sid] = env_entry
            finally:
                scrub_bytearray(ss_buf)
                scrub_bytearray(x_ss_buf)
                scrub_bytearray(kek_buf)
                del ss_buf, x_ss_buf, kek_buf

        return {
            "qid": int(qid) if str(qid).isdigit() else qid,
            "topic": topic,
            "difficulty": difficulty,
            "algo": algo,
            "aad_version": 2,
            "kem_ct": first_kem_ct,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "aes_ct": base64.b64encode(aes_ct).decode("ascii"),
            "envelopes": envelopes,
        }
    finally:
        scrub_bytearray(dek_buf)
        del dek_buf
        gc.collect()


def decrypt_question(
    encrypted_record: Dict[str, Any],
    sk: Union[bytes, bytearray],
    *,
    allow_legacy_v1: bool = False,
) -> str:
    """
    Decrypt a single-recipient question record using an ML-KEM-768 secret key.
    AAD v1 is rejected on runtime paths unless ``allow_legacy_v1=True`` (migration only).
    """
    _validate_mlkem_sk(sk)
    aad, _ = _extract_aad_for_record(encrypted_record, allow_legacy_v1=allow_legacy_v1)
    kem_ct = _b64decode_strict(encrypted_record["kem_ct"], MLKEM768_CT_LEN, "kem_ct")
    nonce = _b64decode_strict(encrypted_record["nonce"], AESGCM_NONCE_LEN, "nonce")
    aes_ct = _b64decode_strict(encrypted_record["aes_ct"], None, "aes_ct")

    ss_buf = mlkem_decaps(sk, kem_ct)
    dek_buf: Optional[bytearray] = None
    try:
        dek_buf = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=DEK_LEN,
                salt=None,
                info=HKDF_INFO,
            ).derive(bytes(ss_buf))
        )
        aesgcm = AESGCM(bytes(dek_buf))
        pt_bytes = aesgcm.decrypt(nonce, aes_ct, aad)
        return pt_bytes.decode("utf-8")
    finally:
        scrub_bytearray(ss_buf)
        scrub_bytearray(dek_buf)
        del ss_buf, dek_buf
        gc.collect()


def _unwrap_dek_for_station(
    encrypted_record: Dict[str, Any],
    station_id: str,
    sk: Union[bytes, bytearray],
    x25519_sk: Optional[Union[bytes, bytearray]] = None,
) -> Tuple[bytearray, bytes]:
    sid = str(station_id or "").strip().lower()
    envelopes = encrypted_record.get("envelopes")
    if not isinstance(envelopes, dict) or sid not in envelopes:
        raise PermissionError(f"Station '{sid}' is not in the authorized envelope recipient set for QID {encrypted_record.get('qid')}.")

    env = envelopes[sid]
    aad, _ = _extract_aad_for_record(encrypted_record)
    kem_ct = _b64decode_strict(env["kem_ct"], MLKEM768_CT_LEN, "kem_ct")
    wrap_nonce = _b64decode_strict(env["wrapped_dek_nonce"], AESGCM_NONCE_LEN, "wrapped_dek_nonce")
    wrapped_dek_ct = _b64decode_strict(env["wrapped_dek_ct"], None, "wrapped_dek_ct")

    ss_buf = mlkem_decaps(sk, kem_ct)
    x_ss_buf: Optional[bytearray] = None
    kek_buf: Optional[bytearray] = None
    try:
        if env.get("x25519_eph_pk"):
            if not x25519_sk:
                raise ValueError(f"X25519 private key required to decrypt hybrid envelope for station '{sid}'.")
            eph_pk_bytes = _b64decode_strict(env["x25519_eph_pk"], X25519_KEY_LEN, "x25519_eph_pk")
            priv_x = x25519.X25519PrivateKey.from_private_bytes(bytes(x25519_sk))
            pub_eph = x25519.X25519PublicKey.from_public_bytes(eph_pk_bytes)
            x_ss_buf = bytearray(priv_x.exchange(pub_eph))

        kek_buf = _derive_envelope_kek(ss_buf, sid, x25519_ss=x_ss_buf)
        kid = str(env.get("key_id") or "")
        wrap_aad = _build_envelope_wrap_aad(aad, sid, kid) if kid else aad
        dek_raw = AESGCM(bytes(kek_buf)).decrypt(wrap_nonce, wrapped_dek_ct, wrap_aad)
        if len(dek_raw) != DEK_LEN:
            raise ValueError("Unwrapped DEK has invalid length.")
        return bytearray(dek_raw), aad
    finally:
        scrub_bytearray(ss_buf)
        scrub_bytearray(x_ss_buf)
        scrub_bytearray(kek_buf)
        del ss_buf, x_ss_buf, kek_buf


def decrypt_question_for_station(
    encrypted_record: Dict[str, Any],
    station_id: str,
    sk: Union[bytes, bytearray],
    *,
    x25519_sk: Optional[Union[bytes, bytearray]] = None,
    allow_legacy_v1: bool = False,
) -> str:
    """
    Decrypt a D1(B) multi-recipient question record using an authorized station's secret key.
    """
    _validate_mlkem_sk(sk)
    if not isinstance(encrypted_record.get("envelopes"), dict) or not encrypted_record.get("envelopes"):
        return decrypt_question(encrypted_record, sk, allow_legacy_v1=allow_legacy_v1)

    dek_buf, aad = _unwrap_dek_for_station(encrypted_record, station_id, sk, x25519_sk=x25519_sk)
    try:
        nonce = _b64decode_strict(encrypted_record["nonce"], AESGCM_NONCE_LEN, "nonce")
        aes_ct = _b64decode_strict(encrypted_record["aes_ct"], None, "aes_ct")
        return AESGCM(bytes(dek_buf)).decrypt(nonce, aes_ct, aad).decode("utf-8")
    finally:
        scrub_bytearray(dek_buf)
        del dek_buf
        gc.collect()


def rewrap_question_envelopes(
    encrypted_record: Dict[str, Any],
    authorizer_station_id: str,
    authorizer_sk: Union[bytes, bytearray],
    target_recipients: Dict[str, Union[bytes, bytearray]],
    *,
    rotate_dek: bool = False,
) -> Dict[str, Any]:
    """
    D1(B) station add/remove re-wrap ceremony:
    An existing authorized station unwraps the DEK in RAM and re-encapsulates to the new
    recipient set without server private key custody. When ``rotate_dek=True``, rotates
    both DEK and question AES-256-GCM ciphertext cleanly.
    """
    if not target_recipients:
        raise ValueError("target_recipients must contain at least one station public key.")
    _validate_mlkem_sk(authorizer_sk)

    if rotate_dek:
        plaintext = decrypt_question_for_station(
            encrypted_record, authorizer_station_id, authorizer_sk, allow_legacy_v1=True
        )
        return encrypt_question_for_recipients(
            {
                "qid": encrypted_record["qid"],
                "topic": encrypted_record["topic"],
                "difficulty": encrypted_record["difficulty"],
                "text": plaintext,
            },
            target_recipients,
        )

    if isinstance(encrypted_record.get("envelopes"), dict) and encrypted_record.get("envelopes"):
        dek_buf, aad = _unwrap_dek_for_station(encrypted_record, authorizer_station_id, authorizer_sk)
    else:
        plaintext = decrypt_question(encrypted_record, authorizer_sk, allow_legacy_v1=True)
        return encrypt_question_for_recipients(
            {
                "qid": encrypted_record["qid"],
                "topic": encrypted_record["topic"],
                "difficulty": encrypted_record["difficulty"],
                "text": plaintext,
            },
            target_recipients,
        )

    new_envelopes: Dict[str, Dict[str, Any]] = {}
    first_kem_ct = ""
    try:
        for raw_sid, raw_pk in target_recipients.items():
            sid = str(raw_sid).strip().lower()
            pk_b = _validate_mlkem_pk(raw_pk)
            kem_ct, ss_buf = mlkem_encaps(pk_b)
            kek_buf: Optional[bytearray] = None
            try:
                kid = compute_station_key_id(pk_b)
                kek_buf = _derive_envelope_kek(ss_buf, sid)
                wrap_nonce = os.urandom(AESGCM_NONCE_LEN)
                wrapped_dek = AESGCM(bytes(kek_buf)).encrypt(
                    wrap_nonce, bytes(dek_buf), _build_envelope_wrap_aad(aad, sid, kid)
                )
                kem_ct_b64 = base64.b64encode(kem_ct).decode("ascii")
                if not first_kem_ct:
                    first_kem_ct = kem_ct_b64
                new_envelopes[sid] = {
                    "key_id": kid,
                    "kem_ct": kem_ct_b64,
                    "wrapped_dek_nonce": base64.b64encode(wrap_nonce).decode("ascii"),
                    "wrapped_dek_ct": base64.b64encode(wrapped_dek).decode("ascii"),
                }
            finally:
                scrub_bytearray(ss_buf)
                scrub_bytearray(kek_buf)
                del ss_buf, kek_buf

        updated = dict(encrypted_record)
        updated["kem_ct"] = first_kem_ct
        updated["envelopes"] = new_envelopes
        updated["aad_version"] = max(2, int(updated.get("aad_version") or 2))
        return updated
    finally:
        scrub_bytearray(dek_buf)
        del dek_buf
        gc.collect()


def _build_wrap_aad_v2(username: str, key_id: str, kdf_name: str) -> bytes:
    return json.dumps(
        {
            "v": 2,
            "kdf": str(kdf_name),
            "username": str(username or "").strip().lower(),
            "key_id": str(key_id or "").strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def wrap_private_key(
    sk_bytes: Union[bytes, bytearray],
    password: str,
    username: str = "",
    key_id: str = "",
    *,
    use_argon2: bool = True,
) -> Dict[str, Any]:
    """
    Encrypt an ML-KEM-768 private key under an operator/station password with AAD bound
    to ``username`` and ``key_id``, recording KDF parameters in the bundle.
    """
    if not password or not isinstance(password, str):
        raise ValueError("Password is required to wrap private key.")
    sk_b = _validate_mlkem_sk(sk_bytes)

    salt = os.urandom(16)
    nonce = os.urandom(AESGCM_NONCE_LEN)
    uname = (username or "").strip().lower()
    kid = str(key_id or "").strip()

    if use_argon2:
        kdf_name = "argon2id"
        kdf_params = {
            "m": _ARGON2_MEMORY_COST,
            "t": _ARGON2_TIME_COST,
            "p": _ARGON2_PARALLELISM,
        }
        kek_buf = bytearray(
            Argon2id(
                salt=salt,
                length=32,
                iterations=_ARGON2_TIME_COST,
                lanes=_ARGON2_PARALLELISM,
                memory_cost=_ARGON2_MEMORY_COST,
            ).derive(password.encode("utf-8"))
        )
    else:
        kdf_name = "pbkdf2_sha256"
        kdf_params = {"iterations": _LEGACY_PBKDF2_ITERATIONS}
        kek_buf = bytearray(
            PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=_LEGACY_PBKDF2_ITERATIONS,
            ).derive(password.encode("utf-8"))
        )

    wrap_aad = _build_wrap_aad_v2(uname, kid, kdf_name)
    try:
        ct = AESGCM(bytes(kek_buf)).encrypt(nonce, sk_b, wrap_aad)
        return {
            "encrypted_sk": base64.b64encode(ct).decode("ascii"),
            "kdf_salt": base64.b64encode(salt).decode("ascii"),
            "kdf_nonce": base64.b64encode(nonce).decode("ascii"),
            "kdf": kdf_name,
            "kdf_params": kdf_params,
            "version": 2,
            "username": uname,
            "key_id": kid,
        }
    finally:
        scrub_bytearray(kek_buf)
        del kek_buf


def unwrap_private_key(
    bundle: Dict[str, Any],
    password: str,
    username: Optional[str] = None,
    key_id: Optional[str] = None,
) -> bytearray:
    """
    Unwrap an encrypted ML-KEM-768 private key into a mutable ``bytearray``.
    Supports bound v2 (Argon2id / PBKDF2 with params) and legacy v1 bundles.
    """
    if not password or not isinstance(password, str):
        raise ValueError("Password is required to unwrap private key.")

    ct = _b64decode_strict(bundle["encrypted_sk"], None, "encrypted_sk")
    salt = _b64decode_strict(bundle["kdf_salt"], 16, "kdf_salt")
    nonce = _b64decode_strict(bundle["kdf_nonce"], AESGCM_NONCE_LEN, "kdf_nonce")

    bundle_version = int(bundle.get("version") or 1)
    kdf_name = str(bundle.get("kdf") or ("pbkdf2_sha256" if bundle_version == 1 else "argon2id")).strip().lower()
    kdf_params = bundle.get("kdf_params") if isinstance(bundle.get("kdf_params"), dict) else {}

    bundle_uname = str(bundle.get("username") or "").strip().lower()
    bundle_kid = str(bundle.get("key_id") or "").strip()
    if username is not None and bundle_version >= 2 and bundle_uname != (username or "").strip().lower():
        raise ValueError("Wrapped key username binding mismatch.")
    if key_id is not None and bundle_version >= 2 and bundle_kid != str(key_id or "").strip():
        raise ValueError("Wrapped key key_id binding mismatch.")

    if kdf_name == "argon2id":
        mem = max(1024, int(kdf_params.get("m") or _ARGON2_MEMORY_COST))
        iters = max(1, int(kdf_params.get("t") or _ARGON2_TIME_COST))
        lanes = max(1, int(kdf_params.get("p") or _ARGON2_PARALLELISM))
        kek_buf = bytearray(
            Argon2id(
                salt=salt,
                length=32,
                iterations=iters,
                lanes=lanes,
                memory_cost=mem,
            ).derive(password.encode("utf-8"))
        )
    elif kdf_name in ("pbkdf2_sha256", "pbkdf2-sha256"):
        iters = max(100_000, int(kdf_params.get("iterations") or _LEGACY_PBKDF2_ITERATIONS))
        kek_buf = bytearray(
            PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=iters,
            ).derive(password.encode("utf-8"))
        )
    else:
        raise ValueError(f"Unsupported key-wrap KDF: {kdf_name}")

    wrap_aad = _build_wrap_aad_v2(bundle_uname, bundle_kid, kdf_name) if bundle_version >= 2 else _LEGACY_WRAP_AAD
    try:
        sk_raw = AESGCM(bytes(kek_buf)).decrypt(nonce, ct, wrap_aad)
        return bytearray(_validate_mlkem_sk(sk_raw))
    finally:
        scrub_bytearray(kek_buf)
        del kek_buf


def run_mlkem_kat_selfcheck() -> Dict[str, Any]:
    """
    Executes pinned NIST FIPS-203 ML-KEM-768 Known-Answer Test vectors (deterministic
    SHA-256 reference verification) plus live backend encaps/decaps, implicit rejection,
    and D1(B) multi-recipient envelope validation.
    """
    kat_vec = PINNED_FIPS203_MLKEM768_KAT
    ek_det, dk_det = ML_KEM_768.key_derive(
        bytes.fromhex(kat_vec["d_hex"]) + bytes.fromhex(kat_vec["z_hex"])
    )
    ss_det, ct_det = ML_KEM_768._encaps_internal(ek_det, bytes.fromhex(kat_vec["m_hex"]))
    ss_det_dec = ML_KEM_768.decaps(dk_det, ct_det)
    ek_hash = hashlib.sha256(ek_det).hexdigest()
    ct_hash = hashlib.sha256(ct_det).hexdigest()
    assert ek_hash == kat_vec["ek_sha256"], f"FIPS-203 ek digest mismatch: {ek_hash}"
    assert ct_hash == kat_vec["ct_sha256"], f"FIPS-203 ct digest mismatch: {ct_hash}"
    assert ss_det.hex() == kat_vec["ss_hex"], "FIPS-203 shared secret mismatch"
    assert ss_det_dec == ss_det, "FIPS-203 deterministic decaps mismatch"

    pk1, sk1 = mlkem_keygen()
    pk2, sk2 = mlkem_keygen()
    try:
        ct, ss_enc = mlkem_encaps(pk1)
        ss_dec = mlkem_decaps(sk1, ct)
        ss_wrong_sk = mlkem_decaps(sk2, ct)
        tampered_ct = bytearray(ct)
        tampered_ct[0] ^= 0xFF
        ss_tampered = mlkem_decaps(sk1, tampered_ct)
        assert bytes(ss_enc) == bytes(ss_dec)
        assert bytes(ss_wrong_sk) != bytes(ss_enc)
        assert bytes(ss_tampered) != bytes(ss_enc)

        enc = encrypt_question_for_recipients(
            {"qid": 1, "topic": "A|B", "difficulty": "medium", "text": "KAT payload"},
            {"station_1": pk1},
        )
        assert decrypt_question_for_station(enc, "station_1", sk1) == "KAT payload"
        return {
            "status": "PASS",
            "backend": MLKEM_BACKEND,
            "constant_time": MLKEM_IS_CONSTANT_TIME,
            "pk_len": len(pk1),
            "sk_len": len(sk1),
            "ct_len": len(ct),
            "pinned_fips203_ek_sha256": ek_hash,
            "pinned_fips203_ct_sha256": ct_hash,
        }
    finally:
        scrub_bytearray(sk1)
        scrub_bytearray(sk2)
        scrub_bytearray(ss_enc)
        scrub_bytearray(ss_dec)
        scrub_bytearray(ss_wrong_sk)
        scrub_bytearray(ss_tampered)


def mlkem_boot_self_test() -> Dict[str, Any]:
    """
    Boot self-test verifying the active ML-KEM-768 backend and pinned NIST FIPS-203 KAT vectors.
    Fails closed in production mode when liboqs / liboqs-python is missing. Emits no secrets.
    """
    import security_config as _sec_cfg

    env_mode = _sec_cfg.get_env_mode() or "unset"
    backend_name = require_audited_mlkem_backend()
    kat_res = run_mlkem_kat_selfcheck()
    is_const = backend_name == "liboqs"
    logger.info(
        "[BOOT] ML-KEM-768 self-test PASS backend=%s constant_time=%s kat=PASS env=%s pk_len=%s ct_len=%s",
        backend_name,
        is_const,
        env_mode,
        kat_res.get("pk_len"),
        kat_res.get("ct_len"),
    )
    return {
        "status": "PASS",
        "backend": backend_name,
        "constant_time": is_const,
        "kat_passed": kat_res.get("status") == "PASS",
        "env": env_mode,
        "pk_len": kat_res.get("pk_len"),
        "ct_len": kat_res.get("ct_len"),
    }
