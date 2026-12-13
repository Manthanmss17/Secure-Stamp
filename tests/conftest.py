"""Pytest configuration enforcing offline test isolation across all tests."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import enforce_offline_env

enforce_offline_env()
