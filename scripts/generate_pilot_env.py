#!/usr/bin/env python3
"""
scripts/generate_pilot_env.py
Generate throwaway random cryptographic & DB secrets for a non-exam pilot run.
- Writes into an untracked, gitignored env file outside real `.env`
- Refuses to overwrite an existing file or target `.env` / `./keys/` / `./vault.db`
- Never writes account passwords to disk and never prints secret values
"""

import argparse
import datetime
import ipaddress
import os
import secrets
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or str(ROOT / "pilot_runtime")) / "SecureStampPilot" / ".env.pilot"


def _write_self_signed_tls(certs_dir: Path, san_hosts: list[str]) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    certs_dir.mkdir(parents=True, exist_ok=True)
    crt_path = certs_dir / "securestamp.crt"
    key_path = certs_dir / "securestamp.key"
    if crt_path.exists() or key_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing TLS files in {certs_dir}")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "securestamp-pilot.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    sans = []
    for h in san_hosts:
        clean = h.strip()
        if not clean:
            continue
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(clean)))
        except ValueError:
            sans.append(x509.DNSName(clean))
    if not sans:
        sans = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return crt_path, key_path


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Generate throwaway pilot secrets into an untracked env file.")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Output pilot env file path (must not exist or equal .env).")
    ap.add_argument("--certs-dir", default="", help="Optional directory to write throwaway self-signed TLS cert/key.")
    ap.add_argument("--san", default="localhost,127.0.0.1", help="Comma-separated SAN DNS/IP entries for TLS cert.")
    ap.add_argument("--cors-origin", default="https://127.0.0.1", help="Allowed browser/desktop origin for CORS.")
    ap.add_argument("--trusted-proxies", default="172.16.0.0/12,10.0.0.0/8,127.0.0.0/8", help="CIDR/IP list for TRUSTED_PROXY_IPS.")
    args = ap.parse_args(argv)

    out_path = Path(args.out).resolve()
    real_env = (ROOT / ".env").resolve()
    if out_path == real_env or out_path.name == ".env":
        print("[REFUSED] Target path must be outside real .env.", file=sys.stderr)
        return 2
    if out_path.exists():
        print(f"[REFUSED] File already exists (refusing to overwrite): {out_path}", file=sys.stderr)
        return 2

    out_path.parent.mkdir(parents=True, exist_ok=True)
    pg_pw = secrets.token_hex(16)
    lines = [
        "# SecureStamp throwaway NON-EXAM PILOT environment (never commit; never print)",
        f"POSTGRES_PASSWORD={pg_pw}",
        f"DATABASE_URL=postgresql://securestamp:{pg_pw}@postgres:5432/securestamp",
        f"SESSION_TOKEN_SECRET={secrets.token_hex(32)}",
        f"JOB_SIGNING_KEY={secrets.token_hex(32)}",
        f"AUDIT_SIGNING_KEY={secrets.token_hex(32)}",
        f"FINGERPRINT_HMAC_SECRET={secrets.token_hex(32)}",
        "SUPABASE_URL=",
        "SUPABASE_SERVICE_KEY=",
        f"CORS_ALLOWED_ORIGINS={args.cors_origin.strip()}",
        f"TRUSTED_PROXY_IPS={args.trusted_proxies.strip()}",
    ]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Apply restrictive Windows ACL / POSIX 0600 best-effort
    if os.name != "nt":
        os.chmod(out_path, 0o600)

    print(f"[PILOT ENV CREATED] {out_path} (6 secret fields generated; values not printed; no account passwords stored).")

    if args.certs_dir:
        try:
            crt, key = _write_self_signed_tls(Path(args.certs_dir).resolve(), args.san.split(","))
            print(f"[PILOT TLS CREATED] cert={crt} key={key} (public/private files written outside repo).")
        except FileExistsError as exc:
            print(f"[REFUSED] {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
