"""Station identity key generation & two-person enrollment helper for pilots.

Generates on the print station PC (never inside repo `.env`, `keys/`, or `vault.db`):
1. Wrapped ML-KEM-768 keystore (`<station_id>_mlkem_keystore.json`) via
   ``station_agent.station_keystore.enroll_local_station_keypair``
2. Passphrase-encrypted Ed25519 private key PEM (`<station_id>_ed25519.pem`)
3. Public registration bundle (`<station_id>_public.json`) containing ONLY public
   keys and the SHA-256 ML-KEM key fingerprint expected by
   ``POST /api/v1/stations/{station_id}/approve``.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.pilot_bootstrap_accounts import make_urllib_requester  # noqa: E402
from station_agent import station_keystore  # noqa: E402


def _assert_safe_out_dir(out_dir: Path) -> None:
    res = out_dir.resolve()
    forbidden = [
        ROOT_DIR.resolve(),
        (ROOT_DIR / "keys").resolve(),
        (ROOT_DIR / ".env").resolve(),
        (ROOT_DIR / "vault.db").resolve(),
    ]
    if res in forbidden or (ROOT_DIR / "keys").resolve() in res.parents:
        raise ValueError(f"Refusing protected station key output directory: {res}")


def generate_station_identity_bundle(
    *,
    station_id: str,
    operator_username: str,
    out_dir: str | Path,
    passphrase: str,
    force: bool = False,
) -> Dict[str, Any]:
    """Generate wrapped ML-KEM-768 + encrypted Ed25519 station keys outside repo."""
    sid = (station_id or "").strip().lower()
    op = (operator_username or "").strip().lower()
    if not sid or " " in sid:
        raise ValueError("station_id must be non-empty without spaces.")
    if not op:
        raise ValueError("operator_username is required.")
    if len(passphrase) < 8:
        raise ValueError("Station key wrapping passphrase must be at least 8 characters.")

    target = Path(out_dir).resolve()
    _assert_safe_out_dir(target)
    target.mkdir(parents=True, exist_ok=True)

    mlkem_path = target / f"{sid}_mlkem_keystore.json"
    ed_pem_path = target / f"{sid}_ed25519.pem"
    pub_bundle_path = target / f"{sid}_public.json"

    if not force:
        for p in (mlkem_path, ed_pem_path, pub_bundle_path):
            if p.exists():
                raise FileExistsError(f"Station key artifact already exists (use --force to overwrite): {p}")

    # 1. Generate & wrap ML-KEM-768 keypair locally
    pub_rec = station_keystore.enroll_local_station_keypair(
        keystore_path=str(mlkem_path),
        username=op,
        passphrase=passphrase,
        station_id=sid,
        force=force,
    )
    pk_bytes = base64.b64decode(pub_rec["mlkem_public_key_b64"])
    fp_sha256 = hashlib.sha256(pk_bytes).hexdigest()

    # 2. Generate passphrase-encrypted Ed25519 station identity signing key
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
        **public_bundle,
        "mlkem_keystore_path": str(mlkem_path),
        "ed25519_key_path": str(ed_pem_path),
        "public_bundle_path": str(pub_bundle_path),
    }


def sign_station_challenge(
    *,
    ed25519_key_path: str | Path,
    passphrase: str,
    station_id: str,
    nonce: str,
    operator_username: str,
) -> str:
    """Sign a server station-challenge nonce and return the X-Station-Assertion JSON string."""
    priv = serialization.load_pem_private_key(
        Path(ed25519_key_path).read_bytes(),
        password=passphrase.encode("utf-8"),
    )
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("Key file is not an Ed25519 private key.")
    sid = station_id.strip().lower()
    op = operator_username.strip().lower()
    sig_hex = priv.sign(f"{sid}|{nonce}|{op}".encode("utf-8")).hex()
    return json.dumps({"station_id": sid, "nonce": nonce, "sig_hex": sig_hex})


def propose_station_enrollment(
    *,
    api_url: str,
    public_bundle_path: str | Path,
    proposer_username: str,
    proposer_password: str,
    requester: Optional[Callable[..., Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Log in as proposer (COE) and submit public keys to POST /api/v1/stations/enroll."""
    base = api_url.rstrip("/")
    call = requester or make_urllib_requester(api_url=base)
    pub_data = json.loads(Path(public_bundle_path).read_text(encoding="utf-8"))

    st_l, b_l = call(
        f"{base}/api/v1/auth/login",
        method="POST",
        body={"username": proposer_username, "password": proposer_password},
    )
    if st_l != 200 or not b_l.get("access_token"):
        raise RuntimeError(f"Proposer login failed ({st_l}): {b_l}")

    st_e, b_e = call(
        f"{base}/api/v1/stations/enroll",
        method="POST",
        body={
            "station_id": pub_data["station_id"],
            "operator_username": pub_data["operator_username"],
            "mlkem_public_key_b64": pub_data["mlkem_public_key_b64"],
            "station_auth_pubkey_b64": pub_data["station_auth_pubkey_b64"],
        },
        token=b_l["access_token"],
    )
    if st_e not in (200, 201):
        raise RuntimeError(f"Station enroll failed ({st_e}): {b_e}")
    return b_e


def approve_station_enrollment(
    *,
    api_url: str,
    station_id: str,
    expected_fingerprint_sha256: str,
    approver_username: str,
    approver_password: str,
    requester: Optional[Callable[..., Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Log in as distinct second approver and activate the station via SHA-256 fingerprint."""
    base = api_url.rstrip("/")
    call = requester or make_urllib_requester(api_url=base)
    sid = station_id.strip().lower()

    login_url = (
        f"{base}/api/v1/auth/institute-admin/login"
        if approver_username.strip().lower() in ("pilot-ia", "institute_admin")
        else f"{base}/api/v1/auth/login"
    )
    st_l, b_l = call(
        login_url,
        method="POST",
        body={"username": approver_username, "password": approver_password},
    )
    if st_l != 200 or not b_l.get("access_token"):
        raise RuntimeError(f"Approver login failed ({st_l}): {b_l}")

    st_a, b_a = call(
        f"{base}/api/v1/stations/{sid}/approve",
        method="POST",
        body={
            "fingerprint_sha256": expected_fingerprint_sha256.strip().lower(),
            "password": approver_password,
        },
        token=b_l["access_token"],
    )
    if st_a != 200:
        raise RuntimeError(f"Station approval failed ({st_a}): {b_a}")
    return b_a


def main() -> int:
    parser = argparse.ArgumentParser(description="Station ML-KEM-768 + Ed25519 keygen and 2-person enrollment helper.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate station ML-KEM-768 + Ed25519 keypairs locally.")
    p_gen.add_argument("--station-id", default="STA-PILOT-01")
    p_gen.add_argument("--operator", default="pilot-operator-1")
    p_gen.add_argument("--out-dir", default="pilot_runtime/station_STA-PILOT-01")
    p_gen.add_argument("--force", action="store_true")

    p_prop = sub.add_parser("propose", help="Propose station public keys via POST /api/v1/stations/enroll.")
    p_prop.add_argument("--api-url", default="https://localhost")
    p_prop.add_argument("--ca-cert", default="")
    p_prop.add_argument("--insecure", action="store_true")
    p_prop.add_argument("--public-bundle", required=True)
    p_prop.add_argument("--proposer", default="pilot-approver-1")

    p_app = sub.add_parser("approve", help="Approve pending station as a second distinct human.")
    p_app.add_argument("--api-url", default="https://localhost")
    p_app.add_argument("--ca-cert", default="")
    p_app.add_argument("--insecure", action="store_true")
    p_app.add_argument("--station-id", default="STA-PILOT-01")
    p_app.add_argument("--fingerprint", required=True, help="Out-of-band SHA-256 ML-KEM key fingerprint.")
    p_app.add_argument("--approver", default="pilot-approver-2")

    args = parser.parse_args()

    if args.cmd == "generate":
        passphrase = getpass.getpass("Enter passphrase to wrap station private keys (min 8 chars): ")
        res = generate_station_identity_bundle(
            station_id=args.station_id,
            operator_username=args.operator,
            out_dir=args.out_dir,
            passphrase=passphrase,
            force=args.force,
        )
        print(f"[STATION KEYS GENERATED] station_id={res['station_id']} key_id={res['key_id']}")
        print(f"  Public bundle JSON : {res['public_bundle_path']}")
        print(f"  SHA-256 fingerprint: {res['fingerprint_sha256']}")
        print("  Private files written outside repo with encrypted/wrapped keys (passphrase not saved).")
        return 0

    req = make_urllib_requester(
        api_url=args.api_url,
        ca_cert=args.ca_cert,
        insecure=args.insecure or not bool(args.ca_cert),
    )
    if args.cmd == "propose":
        pw = getpass.getpass(f"Password for proposer ({args.proposer}): ")
        res = propose_station_enrollment(
            api_url=args.api_url,
            public_bundle_path=args.public_bundle,
            proposer_username=args.proposer,
            proposer_password=pw,
            requester=req,
        )
        st = res.get("station", {})
        print(f"[STATION PROPOSED] station_id={st.get('station_id')} status={st.get('status')}")
        print(f"  Confirm SHA-256 out-of-band to second approver: {st.get('fingerprint_sha256')}")
        return 0

    if args.cmd == "approve":
        pw = getpass.getpass(f"Password for second approver ({args.approver}): ")
        res = approve_station_enrollment(
            api_url=args.api_url,
            station_id=args.station_id,
            expected_fingerprint_sha256=args.fingerprint,
            approver_username=args.approver,
            approver_password=pw,
            requester=req,
        )
        st = res.get("station", {})
        print(f"[STATION APPROVED] station_id={st.get('station_id')} status={st.get('status')} approved_by={st.get('approved_by')}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
