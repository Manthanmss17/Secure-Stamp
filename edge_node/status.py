"""Backward-compatible proxy shim for station_agent.status."""
import sys
import station_agent.status as _impl

sys.modules[__name__] = _impl
