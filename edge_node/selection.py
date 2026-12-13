"""Backward-compatible proxy shim for station_agent.selection."""
import sys
import station_agent.selection as _impl

sys.modules[__name__] = _impl
