"""Backward-compatible proxy shim for station_agent.job_verify."""
import sys
import station_agent.job_verify as _impl

sys.modules[__name__] = _impl
