"""Backward-compatible proxy shim for station_agent.printer_health."""
import sys
import station_agent.printer_health as _impl

sys.modules[__name__] = _impl
