"""Backward-compatible proxy shim for station_agent.edge_main."""
import sys
import station_agent.edge_main as _impl

sys.modules[__name__] = _impl
