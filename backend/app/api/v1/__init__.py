"""
API v1 canonical router registration (Section 4):
Registers canonical /api/v1/... endpoints mirroring all legacy /admin/... and
/api/fingerprints* / /api/forensics* routes while keeping deprecated aliases active
for one release.
"""

from typing import Iterable, Tuple
from fastapi import APIRouter
from fastapi.routing import APIRoute


LEGACY_TO_V1_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("/admin/", "/api/v1/admin/"),
    ("/api/fingerprints", "/api/v1/fingerprints"),
    ("/api/forensics", "/api/v1/forensics"),
)


def mount_canonical_v1_mirrors(app) -> int:
    """
    Idempotently mirror any non-/api/v1 routes under /api/v1/... preserving the
    exact endpoint callable, HTTP methods, and Depends(...) security dependencies.
    """
    existing = {
        (tuple(sorted(r.methods or ())), r.path)
        for r in app.routes
        if isinstance(r, APIRoute)
    }
    added = 0
    snapshot = [r for r in app.routes if isinstance(r, APIRoute)]
    for route in snapshot:
        for old_p, new_p in LEGACY_TO_V1_PREFIXES:
            if not route.path.startswith(old_p):
                continue
            v1_path = new_p + route.path[len(old_p):]
            key = (tuple(sorted(route.methods or ())), v1_path)
            if key in existing:
                continue
            router = APIRouter()
            router.add_api_route(
                v1_path,
                route.endpoint,
                methods=sorted(m for m in (route.methods or set()) if m not in ("HEAD", "OPTIONS")),
                dependencies=list(route.dependencies or []),
                summary=route.summary,
                description=route.description,
                response_model=None,
                tags=[*(route.tags or []), "v1"],
            )
            app.include_router(router)
            existing.add(key)
            added += 1
            break
    return added
