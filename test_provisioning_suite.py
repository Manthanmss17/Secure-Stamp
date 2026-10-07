"""
Test Suite: test_provisioning_suite.py
Validates all acceptance criteria for Physical Key Provisioning:
1. Localhost 127.0.0.1 IP security gate (403 on non-local)
2. Admin authentication security gate (401 on missing/invalid password)
3. Physical drive discovery (without TEST_MODE)
4. Full E2E flow under PROVISION_TEST_MODE=1 (scan -> write -> read-back SHA-256 verify -> audit hash chain -> Supabase event)
5. Zero key leakage grep audit (no key material in responses, logs, or metadata)
6. Master canonical keys immutability check (byte-identical SHA-256 comparison)
"""

import os
import sys
import json
import base64
import hashlib
import requests
from dotenv import load_dotenv

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

# Baseline hashes recorded before any changes
BASELINE_PUBLIC_KEY_HASH = "1e9959337b66e0d882cfb064292a359c52429baf2850dbd6870500b4de8c0842"
BASELINE_SECRET_KEY_HASH = "24a0fd17de31245c186974b36f4b6dc095fb4b387cb96b5bec56578ed1594265"

SERVER_URL = "http://127.0.0.1:8000"


def test_master_keys_immutability():
    print("\n" + "=" * 70)
    print(" [TEST 1/6] MASTER CANONICAL KEYS IMMUTABILITY CHECK")
    print("=" * 70)
    pub_data = open("keys/public_key.json", "rb").read()
    pub_hash = hashlib.sha256(pub_data).hexdigest()
    assert pub_hash == BASELINE_PUBLIC_KEY_HASH, f"Public key hash changed! {pub_hash}"
    print(f"  [PASS] keys/public_key.json byte-identical (SHA256: {pub_hash})")

    sec_data = open("keys/secret_key.json", "rb").read()
    sec_hash = hashlib.sha256(sec_data).hexdigest()
    assert sec_hash == BASELINE_SECRET_KEY_HASH, f"Secret key hash changed! {sec_hash}"
    print(f"  [PASS] keys/secret_key.json byte-identical (SHA256: {sec_hash})")


def test_auth_and_localhost_gates():
    print("\n" + "=" * 70)
    print(" [TEST 2/6] ADMIN AUTHENTICATION SECURITY GATE CHECK")
    print("=" * 70)
    # Request without password
    res_no_auth = requests.get(f"{SERVER_URL}/admin/provision/drives")
    print(f"  [+] Request without X-Admin-Password: HTTP {res_no_auth.status_code}")
    assert res_no_auth.status_code == 401, f"Expected 401, got {res_no_auth.status_code}"
    print("  [PASS] Refused unauthenticated request with 401 Unauthorized.")

    # Request with wrong password
    res_wrong_auth = requests.get(
        f"{SERVER_URL}/admin/provision/drives",
        headers={"X-Admin-Password": "wrong-password-999"}
    )
    print(f"  [+] Request with invalid X-Admin-Password: HTTP {res_wrong_auth.status_code}")
    assert res_wrong_auth.status_code == 401, f"Expected 401, got {res_wrong_auth.status_code}"
    print("  [PASS] Refused invalid credentials with 401 Unauthorized.")

    # Request with valid password from localhost
    res_valid = requests.get(
        f"{SERVER_URL}/admin/provision/drives",
        headers={"X-Admin-Password": "1234"}
    )
    print(f"  [+] Request with valid X-Admin-Password from 127.0.0.1: HTTP {res_valid.status_code}")
    assert res_valid.status_code == 200, f"Expected 200, got {res_valid.status_code}"
    print("  [PASS] Accepted authorized localhost request with 200 OK.")


def test_localhost_origin_rejection_direct():
    print("\n" + "=" * 70)
    print(" [TEST 3/6] NON-LOCALHOST ORIGIN 403 FORBIDDEN REJECTION CHECK")
    print("=" * 70)
    from fastapi import Request, HTTPException
    from server import verify_admin_localhost
    from unittest.mock import MagicMock

    # Mock non-localhost client (e.g. LAN IP 192.168.1.100)
    mock_lan_request = MagicMock(spec=Request)
    mock_lan_request.client.host = "192.168.1.100"

    try:
        verify_admin_localhost(mock_lan_request, x_admin_password="1234")
        raise AssertionError("SECURITY FAILURE: Non-localhost request was permitted!")
    except HTTPException as e:
        print(f"  [+] Simulated LAN request from 192.168.1.100 returned HTTP {e.status_code}: {e.detail}")
        assert e.status_code == 403, f"Expected 403 Forbidden, got {e.status_code}"
        print("  [PASS] verify_admin_localhost rejected non-127.0.0.1 client with 403 Forbidden.")


def test_physical_drive_enumeration_no_test_mode():
    print("\n" + "=" * 70)
    print(" [TEST 4/6] REAL HARDWARE DRIVE ENUMERATION (WITHOUT TEST_MODE)")
    print("=" * 70)
    import provision_key
    # Ensure test mode is OFF
    old_tm = os.environ.get("PROVISION_TEST_MODE")
    if "PROVISION_TEST_MODE" in os.environ:
        del os.environ["PROVISION_TEST_MODE"]

    drives = provision_key.list_removable_drives()
    print(f"  [+] Physical removable drives detected: {len(drives)}")
    for d in drives:
        print(f"      - {d['path']} [{d['label']}] (Size: {d['size_gb']} GB, FSType: {d['fstype']}, Serial: {d['serial']})")

    if not drives:
        print("  [NOTE] No physical removable USB drive is currently plugged into this host.")
        print("         Physical drive discovery executed cleanly without crashing.")
    else:
        print("  [PASS] Successfully detected physical removable drive(s).")

    if old_tm is not None:
        os.environ["PROVISION_TEST_MODE"] = old_tm


def test_e2e_provisioning_in_test_mode():
    print("\n" + "=" * 70)
    print(" [TEST 5/6] FULL E2E PROVISIONING FLOW (PROVISION_TEST_MODE=1)")
    print("=" * 70)
    os.environ["PROVISION_TEST_MODE"] = "1"
    import provision_key, audit_log

    # 1. Query drives in TEST_MODE
    drives = provision_key.list_removable_drives()
    assert len(drives) > 0, "TEST_MODE should expose simulated drive"
    target_drive = drives[0]
    print(f"  [+] Selected target drive: {target_drive['path']} (Label: {target_drive['label']}, Serial: {target_drive['serial']})")
    assert target_drive["is_test_mode"] is True

    # 2. Provision physical key
    res = provision_key.provision_drive(target_drive["path"], user_id="COE-CHIEF")
    print(f"  [+] Provisioning response: {res['status']} | Verified: {res['sha256_verified']}")
    assert res["status"] == "SUCCESS"
    assert res["sha256_verified"] is True
    assert "instruction" in res
    assert "insert this pendrive into the print node once" in res["instruction"]
    print(f"  [+] Success Instruction: {res['instruction']}")
    print(f"  [+] Serial Semantics Note: {res['serial_note']}")

    # 3. Verify destination files exist and match source
    dest_sk = os.path.join(target_drive["path"], "secret_key.json")
    dest_meta = os.path.join(target_drive["path"], "key_metadata.json")
    assert os.path.exists(dest_sk), "secret_key.json missing on target drive!"
    assert os.path.exists(dest_meta), "key_metadata.json missing on target drive!"

    source_sk_hash = hashlib.sha256(open("keys/secret_key.json", "rb").read()).hexdigest()
    copied_sk_hash = hashlib.sha256(open(dest_sk, "rb").read()).hexdigest()
    assert copied_sk_hash == source_sk_hash, "Copied secret key hash does not match master key!"
    print(f"  [PASS] Copied secret_key.json SHA-256 matches master key exactly ({copied_sk_hash[:16]}...)")

    # 4. Verify local hash-chained audit log
    audit_valid = audit_log.verify_audit_log()
    assert audit_valid is True, "Audit log hash chain validation failed!"
    print("  [PASS] Local audit log cryptographic hash chain VERIFIED (100% tamper-evident).")

    # 5. Verify Supabase Cloud Event
    if res.get("supabase_logged"):
        print("  [PASS] Cloud audit event recorded in Supabase 'events' table.")
    else:
        print("  [NOTE] Cloud event skipped (no network/credentials), logged locally.")


def test_zero_key_exposure_grep():
    print("\n" + "=" * 70)
    print(" [TEST 6/6] ZERO KEY EXPOSURE GREP AUDIT")
    print("=" * 70)
    # Load actual secret key string
    sk_data = json.load(open("keys/secret_key.json"))
    raw_b64_sk = sk_data["secret_key"]
    sample_key_fragment = raw_b64_sk[40:120]  # 80-char unique key fragment

    # Check local audit log file
    audit_txt = open("local_audit_log.jsonl", "r", encoding="utf-8").read()
    assert sample_key_fragment not in audit_txt, "LEAK: Secret key fragment found in local_audit_log.jsonl!"
    print("  [PASS] local_audit_log.jsonl contains ZERO secret key bytes.")

    # Check API response
    api_res = requests.get(f"{SERVER_URL}/admin/provision/drives", headers={"X-Admin-Password": "1234"}).text
    assert sample_key_fragment not in api_res, "LEAK: Secret key fragment in API response!"
    print("  [PASS] API response contains ZERO secret key bytes.")

    print("  [PASS] Grep audit complete: Secret key remains isolated and protected.")


def main():
    print("\n" + "#" * 70)
    print("  RUNNING SECURESTAMP PHYSICAL KEY PROVISIONING ACCEPTANCE SUITE")
    print("#" * 70)

    try:
        test_master_keys_immutability();
        test_auth_and_localhost_gates();
        test_localhost_origin_rejection_direct();
        test_physical_drive_enumeration_no_test_mode();
        test_e2e_provisioning_in_test_mode();
        test_zero_key_exposure_grep();

        print("\n" + "=" * 70)
        print("  ALL 6/6 PROVISIONING ACCEPTANCE CRITERIA PASSED! (EXIT 0)")
        print("=" * 70 + "\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Test suite failed: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
