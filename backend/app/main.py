"""
Canonical FastAPI application entrypoint (uvicorn backend.app.main:app).
Unifies API routes under /api/v1/... while keeping deprecated aliases for 1 release.
"""

import server as _legacy_server
from backend.app.api.v1 import mount_canonical_v1_mirrors

app = _legacy_server.app
mount_canonical_v1_mirrors(app)

__all__ = ["app"]
