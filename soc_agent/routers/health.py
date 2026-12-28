"""Liveness and readiness endpoints."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Response
from fastapi.responses import PlainTextResponse

from soc_agent import core

from ..auth import (
    SESSION_COOKIE,
    Identity,
    create_session,
    permissions_for,
    require_identity,
    require_permission,
    resolve_token,
    verify_human_credentials,
)
from ..config import Settings
from ..db import connection, target_label
from ..deps import get_services, get_settings
from ..errors import ApiError
from ..metrics import METRICS
from ..schemas import SessionLoginIn
from ..services import Services
from ..services import opa

logger = logging.getLogger("soc_agent.health")
router = APIRouter(tags=["health"])


@router.get("/v1/me")
def me(identity: Identity = Depends(require_identity)) -> dict[str, Any]:
    return {
        "actor_id": identity.actor_id,
        "role": identity.role,
        "source": identity.source,
        "permissions": sorted(permissions_for(identity.role)),
    }


@router.post("/v1/auth/session")
def create_auth_session(
    payload: SessionLoginIn,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if settings.auth_mode == "password":
        if not (
            settings.human_users
            or (settings.human_username and settings.human_password_hash)
        ):
            raise ApiError(503, "LOGIN_NOT_CONFIGURED", "human login is not configured")
        if not payload.username or not payload.password:
            raise ApiError(401, "UNAUTHORIZED", "invalid username or password")
        identity = verify_human_credentials(
            settings, payload.username, payload.password
        )
        if identity is None:
            raise ApiError(401, "UNAUTHORIZED", "invalid username or password")
    else:
        token = (payload.token or "").strip()
        identity = resolve_token(settings, token) if token else None
        if identity is None:
            raise ApiError(401, "UNAUTHORIZED", "invalid access token")
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        SESSION_COOKIE,
        create_session(settings, identity),
        max_age=max(int(settings.session_ttl_seconds), 60),
        httponly=True,
        samesite="lax",
        secure=settings.session_cookie_secure,
        path="/",
    )
    return {
        "actor_id": identity.actor_id,
        "role": identity.role,
        "source": identity.source,
    }


@router.delete("/v1/auth/session")
def delete_auth_session(response: Response) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/v1/auth/config")
def auth_config(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    return {
        "mode": settings.auth_mode,
        "password_login": bool(
            settings.auth_mode == "password"
            and (settings.human_users or settings.human_username)
        ),
        "agent": True,
        "case_ops": True,
        "fp_registry": True,
        "session_cookie": SESSION_COOKIE,
        "session_ttl_seconds": settings.session_ttl_seconds,
        "oidc": (
            {
                "issuer": settings.oidc_issuer,
                "client_id": settings.oidc_client_id,
                "audience": settings.oidc_audience,
                "role_claim": settings.oidc_role_claim,
            }
            if settings.oidc_enabled
            else None
        ),
    }


@router.get("/metrics")
def metrics_endpoint(
    identity: Identity = Depends(require_permission("metrics:read")),
) -> PlainTextResponse:
    return PlainTextResponse(
        METRICS.render(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.get("/healthz")
def healthz(
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        with connection(settings) as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        logger.exception("healthz database check failed")
        response.status_code = 503
        return {
            "status": "error",
            "version": settings.version,
            "time": core.now_iso(),
            "db": "error",
            "error": "database unavailable",
        }
    return {
        "status": "ok",
        "version": settings.version,
        "time": core.now_iso(),
        "db": "ok",
        "db_backend": target_label(settings),
    }


@router.get("/v1/system/metrics")
def system_metrics(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    """Host CPU / memory / disk usage and process uptime, stdlib only."""

    cpu_percent = _cpu_load_percent()
    mem_percent = _memory_percent()
    disk_percent = _disk_percent(settings.db_target)
    worst = max(cpu_percent, mem_percent, disk_percent)
    return {
        "cpu": round(cpu_percent, 1),
        "memory": round(mem_percent, 1),
        "disk": round(disk_percent, 1),
        "status": "error" if worst >= 90 else ("degraded" if worst >= 80 else "ok"),
        "time": core.now_iso(),
        "uptime_seconds": _uptime_seconds(),
    }


def _uptime_seconds() -> int:
    try:
        with open("/proc/uptime", encoding="ascii") as handle:
            return int(float(handle.readline().split()[0]))
    except (OSError, ValueError, IndexError):
        try:
            return int(time.time() - PROCESS_START_TIME)
        except Exception:
            return 0


PROCESS_START_TIME = time.time()


def _cpu_load_percent() -> float:
    try:
        load1, _load5, _load15 = os.getloadavg()
    except OSError:
        return 0.0
    cpu_count = os.cpu_count() or 1
    return min(100.0, load1 / cpu_count * 100.0)


def _memory_percent() -> float:
    try:
        with open("/proc/meminfo", encoding="ascii") as handle:
            fields: dict[str, float] = {}
            for line in handle:
                key, _, rest = line.partition(":")
                fields[key.strip()] = float(rest.split()[0])
        total = fields.get("MemTotal", 0.0)
        available = fields.get("MemAvailable", fields.get("MemFree", 0.0))
    except (OSError, ValueError, IndexError):
        return 0.0
    if total <= 0:
        return 0.0
    return min(100.0, (total - available) / total * 100.0)


def _disk_percent(db_target: str | Path) -> float:
    path = Path(db_target)
    if "://" in str(db_target):
        path = Path("/")
    try:
        usage = os.statvfs(path)
    except OSError:
        return 0.0
    total = usage.f_blocks * usage.f_frsize
    free = usage.f_bavail * usage.f_frsize
    if total <= 0:
        return 0.0
    return min(100.0, (total - free) / total * 100.0)


@router.get("/readyz")
def readyz(
    response: Response,
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        with connection(settings) as conn:
            conn.execute("SELECT 1").fetchone()
        checks["database"] = {"status": "ok", "backend": target_label(settings)}
    except Exception as exc:
        checks["database"] = {"status": "error", "error": str(exc)}

    checks["neo4j"] = services.graph.health()
    checks["redis"] = services.queue.health()
    checks["minio"] = services.objects.health()
    checks["opa"] = opa.health(settings)

    required = ["database"]
    if settings.neo4j_enabled:
        required.append("neo4j")
    if settings.redis_enabled:
        required.append("redis")
    if settings.minio_enabled:
        required.append("minio")
    if settings.opa_enabled:
        required.append("opa")

    failed = [
        name
        for name in required
        if str(checks.get(name, {}).get("status")) != "ok"
    ]
    if failed:
        response.status_code = 503
        return {
            "status": "degraded",
            "version": settings.version,
            "time": core.now_iso(),
            "checks": checks,
            "failed": failed,
        }
    return {
        "status": "ok",
        "version": settings.version,
        "time": core.now_iso(),
        "checks": checks,
    }
