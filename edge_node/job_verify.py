"""
edge_node/job_verify.py
Authenticates and verifies print_job.json from pendrive root using HMAC-SHA256:
- Enforces JOB_SIGNING_KEY presence on edge node
- Recomputes canonical HMAC-SHA256 over job fields
- Rejects before any vault access if tampered, corrupted, or unsigned
"""

import os
import sys
import json
import logging
from typing import Any, Dict

# Permitted import: job_spec.py from root
# Add project root to sys.path if not present so job_spec can be loaded cleanly
_root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

import job_spec

logger = logging.getLogger("edge_node.job_verify")


class JobVerificationError(Exception):
    """Raised when print_job.json is missing, malformed, or fails HMAC verification."""
    pass


def load_and_verify_job(drive_mount: str) -> Dict[str, Any]:
    """
    Loads print_job.json from the drive root and validates its HMAC-SHA256 signature.

    Hard security rule:
    - JOB_SIGNING_KEY must be configured on this edge machine.
    - If signature does not match canonical payload, hard REJECT immediately.

    Args:
        drive_mount: Root path of the pendrive (e.g. 'E:\\' or '/media/usb')

    Returns:
        Verified print job dictionary.

    Raises:
        JobVerificationError: If file is missing or signature verification fails.
    """
    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise JobVerificationError(
            "FATAL: JOB_SIGNING_KEY environment variable is not configured on this edge node. "
            "Refusing to execute unverified print job."
        )

    job_path = os.path.join(drive_mount, "print_job.json")
    if not os.path.exists(job_path):
        raise JobVerificationError(f"Missing print job blueprint on drive: '{job_path}'")

    try:
        with open(job_path, "r", encoding="utf-8") as f:
            job_dict = json.load(f)
    except Exception as e:
        raise JobVerificationError(f"Malformed print_job.json on drive '{drive_mount}': {e}")

    # Check required fields
    if not isinstance(job_dict, dict) or "hmac" not in job_dict:
        raise JobVerificationError(
            f"Invalid print_job.json: missing cryptographic HMAC signature field."
        )

    # Verify HMAC signature
    is_valid = job_spec.verify_job_hmac(job_dict, signing_key)
    if not is_valid:
        raise JobVerificationError(
            f"JOB_TAMPERED: HMAC-SHA256 signature mismatch on drive '{drive_mount}'! "
            f"The print job blueprint has been modified or corrupted. Execution ABORTED."
        )

    logger.info("Successfully verified print job %s (HMAC valid)", job_dict.get("job_id"))
    return job_dict
