"""Backward-compatible proxy shim for station_agent.edge_selftest."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import station_agent.edge_selftest as _impl  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(0 if _impl.run_selftest() else 1)
else:
    sys.modules[__name__] = _impl
