"""Backward-compatible proxy shim for station_agent.station_keystore."""
import sys
import station_agent.station_keystore as _impl

sys.modules[__name__] = _impl
