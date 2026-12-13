"""Backward-compatible proxy shim for station_agent.state."""
import sys
import station_agent.state as _impl

sys.modules[__name__] = _impl
