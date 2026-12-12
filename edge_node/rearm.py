"""
edge_node/rearm.py
Password-gated administrative CLI to reset consumed job states:
- Authenticates admin via ADMIN_PASSWORD environment variable (or console prompt)
- Resets consumed (serial, job_id) records in state.json
- Records a tamper-evident JOB_REARMED event in the local hash chain
"""

import os
import sys
import getpass
import argparse
import logging
from dotenv import load_dotenv

# Permitted import: state module inside edge_node
_curr_dir = os.path.dirname(os.path.abspath(__file__))
if _curr_dir not in sys.path:
    sys.path.insert(0, _curr_dir)

import state
import status

load_dotenv()
logger = logging.getLogger("edge_node.rearm")


def authenticate_admin(provided_password: str = None) -> bool:
    """Verifies admin password against ADMIN_PASSWORD env var (fail closed if unset or default)."""
    expected_pwd = os.environ.get("ADMIN_PASSWORD", "").strip()
    if not expected_pwd or expected_pwd == "1234":
        status.status_err("ADMIN_PASSWORD is not configured or uses forbidden default.")
        return False
    if provided_password:
        return provided_password.strip() == expected_pwd

    prompt_pwd = getpass.getpass("Enter COE Admin Password: ").strip()
    return prompt_pwd == expected_pwd


def main():
    parser = argparse.ArgumentParser(description="SecureStamp Administrative Job Rearm CLI")
    parser.add_argument("--serial", help="Volume serial of the pendrive to rearm")
    parser.add_argument("--job", help="Job ID (e.g. JOB-2026...) to rearm")
    parser.add_argument("--password", help="Admin password for non-interactive execution")
    parser.add_argument("--list", action="store_true", help="List all currently consumed jobs")

    args = parser.parse_args()

    # Authenticate
    if not authenticate_admin(args.password):
        status.status_err("Authentication failed: Invalid admin password.")
        sys.exit(1)

    consumed = state.get_consumed_records()

    if args.list:
        print("\n" + "=" * 60)
        print("  CONSUMED JOBS IN EDGE NODE DATABASE")
        print("=" * 60)
        if not consumed:
            print("  No consumed jobs on record.")
        else:
            for idx, item in enumerate(consumed, 1):
                print(f"  {idx}. Serial: {item.get('serial')} | Job ID: {item.get('job_id')} | Consumed At: {item.get('consumed_at')}")
        print("=" * 60 + "\n")
        return

    serial = args.serial
    job_id = args.job

    if not serial or not job_id:
        if not consumed:
            status.status_warn("No consumed jobs found in state database.")
            return

        print("\nSelect a consumed job to rearm:")
        for idx, item in enumerate(consumed, 1):
            print(f"  [{idx}] Serial: {item.get('serial')} | Job ID: {item.get('job_id')}")

        try:
            choice = input("\nEnter choice number (or 'q' to quit): ").strip()
            if choice.lower() == 'q':
                return
            c_idx = int(choice) - 1
            if 0 <= c_idx < len(consumed):
                serial = consumed[c_idx].get("serial")
                job_id = consumed[c_idx].get("job_id")
            else:
                status.status_err("Invalid selection.")
                return
        except Exception:
            status.status_err("Invalid input.")
            return

    # Execute rearm
    success = state.rearm_job(serial, job_id, rearmed_by="ADMIN_CLI")
    if success:
        status.status_ok(f"Job '{job_id}' on drive '{serial}' REARMED successfully! It can now be printed again.")
    else:
        status.status_warn(f"Job '{job_id}' on drive '{serial}' was not found in consumed records.")


if __name__ == "__main__":
    main()
