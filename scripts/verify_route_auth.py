"""
Authorization CI gate (Section 5 / T2):
Enumerates every APIRoute across both the Cloud API (`backend.app.main:app`)
and the Station Agent API (`station_agent.api:station_app`) including nested
`_IncludedRouter` mirrors, asserting explicit auth/role dependencies.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tests.offline_guard import enforce_offline_env

enforce_offline_env()

from fastapi.routing import APIRoute  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from station_agent import api as station_api  # noqa: E402

PUBLIC_ROUTE_ALLOWLIST = frozenset({
    ("GET", "/"),
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/health/live"),
    ("GET", "/api/v1/health/ready"),
    ("POST", "/api/v1/operator/login"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/institute-admin/login"),
    ("POST", "/api/v1/auth/logout"),
})

ALLOWED_AUTH_DEPENDENCY_NAMES = frozenset({
    "require_coe",
    "require_coe_or_teacher",
    "require_authenticated_actor",
    "require_operator",
    "require_operator_auth_only",
    "require_station_approver",
    "require_institute_admin",
    "_authorize_test_paper_preview",
})


def _iter_api_routes(routes_seq):
    for route in routes_seq:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "original_router") and getattr(route, "original_router") is not None:
            yield from _iter_api_routes(route.original_router.routes)
        elif hasattr(route, "routes") and getattr(route, "routes"):
            yield from _iter_api_routes(route.routes)


def _check_app_routes(app_obj, label: str):
    violations = []
    checked = 0
    seen_route_keys = set()
    for route in _iter_api_routes(app_obj.routes):
        for method in sorted(route.methods or ()):
            if method in ("HEAD", "OPTIONS"):
                continue
            key = (method, route.path)
            if key in seen_route_keys:
                continue
            seen_route_keys.add(key)
            checked += 1
            if key in PUBLIC_ROUTE_ALLOWLIST:
                continue
            dep_names = {
                getattr(dep.call, "__name__", str(dep.call))
                for dep in (route.dependant.dependencies or [])
            }
            if not (dep_names & ALLOWED_AUTH_DEPENDENCY_NAMES):
                violations.append((f"{label}:{method}", route.path, sorted(dep_names)))
    return checked, violations


def check_all_routes() -> int:
    c_cloud, v_cloud = _check_app_routes(backend_main.app, "cloud")
    c_station, v_station = _check_app_routes(station_api.station_app, "station")
    violations = v_cloud + v_station
    checked = c_cloud + c_station

    if violations:
        print(f"[AUTH CI FAIL] Found {len(violations)} unguarded routes:")
        for m, p, deps in violations:
            print(f"  - {m} {p} (deps={deps})")
        return 1

    print(
        f"[AUTH CI OK] Verified explicit auth/role dependencies across all "
        f"{checked} routes (cloud={c_cloud}, station={c_station})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(check_all_routes())
