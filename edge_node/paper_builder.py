"""Backward-compatible proxy shim for station_agent.paper_builder."""
import sys
import station_agent.paper_builder as _impl

sys.modules[__name__] = _impl
