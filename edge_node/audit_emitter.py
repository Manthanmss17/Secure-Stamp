"""Backward-compatible proxy shim for station_agent.audit_emitter."""
import sys
import station_agent.audit_emitter as _impl

sys.modules[__name__] = _impl
