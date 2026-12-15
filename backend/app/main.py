"""
Canonical Cloud FastAPI application entrypoint (uvicorn backend.app.main:app).
Mounts strictly Cloud API routers (auth, health, teacher, coe, stations, operator_cloud,
fingerprints_forensics, institute_admin). Station hardware/GDI printing routes live
strictly in `station_agent.api` and are NOT importable from the cloud backend.
"""

from contextlib import asynccontextmanager
import logging
from fastapi import FastAPI

import security_config as _sec_cfg
from backend.app.api.v1 import mount_canonical_v1_mirrors
from backend.app.api.v1 import (
    auth as auth_router,
    coe as coe_router,
    coe_admin as coe_admin_router,
    fingerprints_forensics as fp_router,
    health as health_router,
    institute_admin as ia_router,
    operator_cloud as op_cloud_router,
    stations as stations_router,
    teacher as teacher_router,
)
from backend.app.core.middleware import configure_app_middleware
from backend.app.repositories.academic_db import sync_local_state_to_supabase

logger = logging.getLogger("securestamp.server")


def _ensure_boot_log_stream() -> None:
    for log_name in ("securestamp", "encryption_engine"):
        lg = logging.getLogger(log_name)
        if not lg.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s"))
            lg.addHandler(handler)
        if lg.level == logging.NOTSET or lg.level > logging.INFO:
            lg.setLevel(logging.INFO)


@asynccontextmanager
async def _app_lifespan(_app: FastAPI):
    _ensure_boot_log_stream()
    _sec_cfg.validate_boot_secrets()
    try:
        from encryption_engine import crypto_core as _cc

        boot_res = _cc.mlkem_boot_self_test()
        logger.info("Boot ML-KEM-768 backend verified: %s (constant_time=%s)", boot_res["backend"], boot_res["constant_time"])
    except Exception as exc:
        logger.error("Boot ML-KEM-768 check failed: %s", exc)
        raise

    try:
        res = sync_local_state_to_supabase()
        if res.get("synced_operators") or res.get("synced_jobs"):
            logger.info(
                "Startup cloud sync reconciled %s operator(s) and %s print_job(s).",
                res["synced_operators"],
                res["synced_jobs"],
            )
    except Exception as exc:
        logger.warning("Startup cloud sync failed: %s", exc)
    yield


def create_cloud_app() -> FastAPI:
    application = FastAPI(
        title="Project SecureStamp - Blind Exam Vault Server",
        description="Zero-Trust Ephemeral Exam Server serving encrypted binary payloads.",
        version="1.0.0",
        lifespan=_app_lifespan,
    )
    configure_app_middleware(application)
    application.include_router(health_router.router)
    application.include_router(auth_router.router)
    application.include_router(teacher_router.router)
    application.include_router(coe_router.router)
    application.include_router(coe_admin_router.router)
    application.include_router(stations_router.router)
    application.include_router(op_cloud_router.router)
    application.include_router(fp_router.router)
    application.include_router(ia_router.router)
    mount_canonical_v1_mirrors(application)
    return application


app = create_cloud_app()

__all__ = ["app", "create_cloud_app"]
