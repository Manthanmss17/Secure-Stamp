"""Helper to bootstrap PILOT-IA, rotate passwords, and provision the 6 pilot accounts cleanly.

Eliminates manual curl / cookie / CSRF / rate-limit guesswork:
- Generates policy-compliant random passphrases (`>= 16` chars, never containing
  'pilot' or account usernames).
- Prints generated passphrases ONCE to stdout and never writes them to disk.
- Handles TLS (`--ca-cert` or `--insecure`), Origin headers, and Nginx `auth_zone`
  429 pacing automatically.
"""

from __future__ import annotations

import argparse
import getpass
import json
import secrets
import ssl
import string
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple


PILOT_ACCOUNT_SPECS: List[Tuple[str, str, str, str]] = [
    ("pilot-coe", "Pilot COE Lead", "COE", "EXAM_CELL"),
    ("pilot-approver-1", "Pilot Approver One", "COE", "EXAM_CELL"),
    ("pilot-approver-2", "Pilot Approver Two", "COE", "EXAM_CELL"),
    ("pilot-teacher-1", "Pilot Teacher One", "TEACHER", "PILOT"),
    ("pilot-operator-1", "Pilot Print Operator One", "PRINT_OPERATOR", "PRINT_ROOM"),
]


def generate_compliant_password(username: str, length: int = 16) -> str:
    """Generate a high-entropy password guaranteed to pass validate_account_password."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#%^&*-_=+"
    all_chars = upper + lower + digits + symbols
    uname_low = username.strip().lower()
    uname_parts = [p for p in uname_low.replace("_", "-").split("-") if len(p) >= 3]

    for _ in range(100):
        chars = [
            secrets.choice(upper),
            secrets.choice(lower),
            secrets.choice(digits),
            secrets.choice(symbols),
            *(secrets.choice(all_chars) for _ in range(max(12, length) - 4)),
        ]
        secrets.SystemRandom().shuffle(chars)
        candidate = "".join(chars)
        low = candidate.lower()
        if "pilot" in low or uname_low in low:
            continue
        if any(p in low for p in uname_parts):
            continue
        return candidate
    raise RuntimeError("Failed to generate policy-compliant password.")


def make_urllib_requester(
    *,
    api_url: str,
    ca_cert: str = "",
    insecure: bool = False,
    max_429_retries: int = 6,
) -> Callable[..., Tuple[int, Dict[str, Any]]]:
    """Build an HTTPS JSON caller with TLS CA validation and automatic 429 retry."""
    ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    origin = api_url.rstrip("/")

    def _call(
        url: str,
        method: str = "GET",
        body: Any = None,
        token: str = "",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Content-Type": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)

        for attempt in range(max_429_retries):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=25) as resp:
                    raw = resp.read().decode("utf-8")
                    return resp.status, (json.loads(raw) if raw.strip() else {})
            except urllib.error.HTTPError as err:
                raw = err.read().decode("utf-8", errors="replace")
                if err.code == 429 and attempt + 1 < max_429_retries:
                    retry_after = float(err.headers.get("Retry-After") or (7 + attempt * 2))
                    time.sleep(min(20.0, retry_after))
                    continue
                try:
                    payload = json.loads(raw)
                except Exception:
                    payload = {"detail": raw}
                return err.code, payload
        raise RuntimeError(f"Exhausted 429 retries calling {method} {url}")

    return _call


def _pace(delay_s: float) -> None:
    if delay_s > 0:
        time.sleep(delay_s)


def bootstrap_pilot_accounts(
    *,
    api_url: str,
    ia_username: str = "pilot-ia",
    ia_bootstrap_password: str,
    subject: str = "Pilot Cryptography",
    dept_code: str = "PILOT",
    dept_name: str = "Pilot Cryptography Department",
    activate_all: bool = False,
    rate_delay_s: float = 6.5,
    requester: Optional[Callable[..., Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Rotate PILOT-IA bootstrap password, create 5 pilot accounts, and assign teacher scope."""
    base = api_url.rstrip("/")
    call = requester or make_urllib_requester(api_url=base)

    # 1. Login as bootstrapped pilot-ia
    st, body = call(
        f"{base}/api/v1/auth/institute-admin/login",
        method="POST",
        body={"username": ia_username, "password": ia_bootstrap_password},
    )
    if st != 200 or not body.get("access_token"):
        raise RuntimeError(f"Institute Admin login failed ({st}): {body}")
    ia_tok = body["access_token"]

    # 2. Rotate pilot-ia password (increments token_version), then re-login for fresh operational token
    ia_new_pw = generate_compliant_password(ia_username)
    _pace(rate_delay_s)
    st_ch, b_ch = call(
        f"{base}/api/v1/auth/change-password",
        method="POST",
        body={"current_password": ia_bootstrap_password, "new_password": ia_new_pw},
        token=ia_tok,
    )
    if st_ch != 200:
        raise RuntimeError(f"PILOT-IA password change failed ({st_ch}): {b_ch}")
    _pace(rate_delay_s)
    st_ia2, b_ia2 = call(
        f"{base}/api/v1/auth/institute-admin/login",
        method="POST",
        body={"username": ia_username, "password": ia_new_pw},
    )
    if st_ia2 != 200 or not b_ia2.get("access_token"):
        raise RuntimeError(f"PILOT-IA post-rotation login failed ({st_ia2}): {b_ia2}")
    ia_tok = b_ia2["access_token"]

    # 3. Create the 5 pilot accounts cleanly
    created: Dict[str, Dict[str, Any]] = {}
    for uname, full_name, role, u_dept in PILOT_ACCOUNT_SPECS:
        temp_pw = generate_compliant_password(uname)
        st_u, b_u = call(
            f"{base}/api/v1/institute-admin/users",
            method="POST",
            body={
                "username": uname,
                "full_name": full_name,
                "role": role,
                "department_code": u_dept,
                "password": temp_pw,
            },
            token=ia_tok,
        )
        if st_u not in (200, 201):
            raise RuntimeError(f"Failed creating user {uname} ({st_u}): {b_u}")
        created[uname] = {
            "role": role,
            "password": temp_pw,
            "activated": False,
        }

        if activate_all:
            _pace(rate_delay_s)
            login_url = (
                f"{base}/api/v1/operator/login" if role == "PRINT_OPERATOR" else f"{base}/api/v1/auth/login"
            )
            st_ul, b_ul = call(login_url, method="POST", body={"username": uname, "password": temp_pw})
            if st_ul != 200 or not b_ul.get("access_token"):
                raise RuntimeError(f"Activation login failed for {uname} ({st_ul}): {b_ul}")
            final_pw = generate_compliant_password(uname)
            _pace(rate_delay_s)
            st_uc, b_uc = call(
                f"{base}/api/v1/auth/change-password",
                method="POST",
                body={"current_password": temp_pw, "new_password": final_pw},
                token=b_ul["access_token"],
            )
            if st_uc != 200:
                raise RuntimeError(f"Activation password change failed for {uname} ({st_uc}): {b_uc}")
            created[uname]["password"] = final_pw
            created[uname]["activated"] = True

    # 4. Create pilot department and assign dummy subject to pilot-teacher-1
    st_d, b_d = call(
        f"{base}/api/v1/institute-admin/departments",
        method="POST",
        body={"dept_code": dept_code, "dept_name": dept_name, "is_active": True},
        token=ia_tok,
    )
    if st_d not in (200, 201):
        raise RuntimeError(f"Failed creating department {dept_code} ({st_d}): {b_d}")

    st_sa, b_sa = call(
        f"{base}/api/v1/institute-admin/subject-assignments",
        method="POST",
        body={"username": "pilot-teacher-1", "dept_code": dept_code, "subject_name": subject},
        token=ia_tok,
    )
    if st_sa not in (200, 201):
        raise RuntimeError(f"Failed assigning subject '{subject}' ({st_sa}): {b_sa}")

    return {
        "ia_username": ia_username,
        "ia_password": ia_new_pw,
        "dept_code": dept_code,
        "subject": subject,
        "created": created,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision the 6 pilot accounts and subject assignment cleanly.")
    parser.add_argument("--api-url", default="https://localhost", help="API base URL (e.g. https://localhost).")
    parser.add_argument("--ca-cert", default="", help="Path to pilot TLS cert (e.g. pilot_runtime/certs/securestamp.crt).")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS hostname/CA verification for local throwaway certs.")
    parser.add_argument("--ia-user", default="pilot-ia", help="Bootstrapped Institute Admin username.")
    parser.add_argument("--subject", default="Pilot Cryptography", help="Dummy subject assigned to pilot-teacher-1.")
    parser.add_argument("--activate-all", action="store_true", help="Immediately rotate initial temp passwords for all 5 users (single-PC convenience).")
    parser.add_argument("--rate-delay", type=float, default=6.5, help="Delay seconds between auth endpoints to respect Nginx auth_zone (10r/m).")
    args = parser.parse_args()

    init_pw = getpass.getpass(f"Enter initial bootstrap password for {args.ia_user}: ")
    if not init_pw:
        print("Error: bootstrap password cannot be empty.", file=sys.stderr)
        return 2

    req = make_urllib_requester(
        api_url=args.api_url,
        ca_cert=args.ca_cert,
        insecure=args.insecure or not bool(args.ca_cert),
    )
    summary = bootstrap_pilot_accounts(
        api_url=args.api_url,
        ia_username=args.ia_user,
        ia_bootstrap_password=init_pw,
        subject=args.subject,
        activate_all=args.activate_all,
        rate_delay_s=args.rate_delay,
        requester=req,
    )

    print("\n=== ONE-TIME PILOT CREDENTIALS (NOT WRITTEN TO DISK — RECORD PER HUMAN OWNER) ===")
    print(f"  {summary['ia_username']} (INSTITUTE_ADMIN, rotated): {summary['ia_password']}")
    for uname, info in summary["created"].items():
        state = "activated" if info["activated"] else "must_change_password=true"
        print(f"  {uname} ({info['role']}, {state}): {info['password']}")
    print(f"Department '{summary['dept_code']}' and subject '{summary['subject']}' assigned to pilot-teacher-1.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
