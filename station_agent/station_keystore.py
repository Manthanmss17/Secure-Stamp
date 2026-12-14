"""
station_agent/station_keystore.py
D1(B) local print-station ML-KEM-768 keystore.
Generates station keypairs on the station PC, wraps the secret key under the
operator's password bound to ``username`` and ``key_id``, and exports ONLY the
public key for cloud enrollment. Private key material never leaves the station.
"""

import json
import logging
import os
import stat
from typing import Any, Dict, Optional, Tuple

from encryption_engine import crypto_core

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")

logger = logging.getLogger("station_agent.keystore")


def _restrict_keystore_acl(path: str) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except Exception as exc:
        logger.debug("Could not apply POSIX keystore ACL on %s: %s", path, exc)


def enroll_local_station_keypair(
    keystore_path: str,
    username: str,
    passphrase: str,
    station_id: Optional[str] = None,
    *,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Generate and wrap a station ML-KEM-768 keypair locally on disk.
    Returns ONLY public registration metadata (never includes plaintext SK).
    """
    if os.path.exists(keystore_path) and not force:
        raise FileExistsError(
            f"Station keystore '{keystore_path}' already exists. Pass force=True to rotate."
        )
    pub_rec, wrapped_sk = crypto_core.generate_station_keypair(
        username=username,
        passphrase=passphrase,
        station_id=station_id,
    )
    doc = {
        "station_id": pub_rec["station_id"],
        "operator_username": pub_rec["operator_username"],
        "key_id": pub_rec["key_id"],
        "algo": pub_rec["algo"],
        "mlkem_public_key_b64": pub_rec["mlkem_public_key_b64"],
        "wrapped_sk": wrapped_sk,
    }
    parent = os.path.dirname(os.path.abspath(keystore_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(keystore_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    _restrict_keystore_acl(keystore_path)
    return pub_rec


def load_station_public_record(keystore_path: str) -> Dict[str, Any]:
    with open(keystore_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    return {
        "station_id": doc["station_id"],
        "operator_username": doc["operator_username"],
        "key_id": doc["key_id"],
        "algo": doc.get("algo", crypto_core.ALGO_IDENTIFIER),
        "mlkem_public_key_b64": doc["mlkem_public_key_b64"],
    }


def unlock_station_secret_key(
    keystore_path: str,
    username: str,
    passphrase: str,
) -> Tuple[str, bytearray]:
    """
    Decrypt the station's local ML-KEM-768 secret key into a mutable ``bytearray``.
    Caller MUST scrub the returned buffer in a ``finally:`` block.
    """
    with open(keystore_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    bundle = doc["wrapped_sk"]
    sk_buf = crypto_core.unwrap_private_key(
        bundle,
        passphrase,
        username=username,
        key_id=doc["key_id"],
    )
    return str(doc["station_id"]), sk_buf
