"""Administrative maintenance endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from .. import retention, system_settings as sys_settings
from ..auth import Identity, require_admin
from ..config import Settings
from ..deps import get_db, get_services, get_settings
from ..errors import ApiError
from ..services import Services
from ..services.graph import GraphUnavailable

router = APIRouter(tags=["admin"])


@router.get("/v1/admin/settings")
def get_admin_settings(
    identity: Identity = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    return sys_settings.get_system_settings(conn, settings)


@router.post("/v1/admin/settings")
def save_admin_settings(
    body: dict[str, Any],
    identity: Identity = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise ApiError(400, "VALIDATION_ERROR", "request body must be a JSON object")
    try:
        return sys_settings.save_system_settings(
            conn, settings, body, identity.actor_id
        )
    except ValueError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


@router.get("/v1/admin/retention/policy")
def retention_policy(
    identity: Identity = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    runtime = sys_settings.get_system_settings(conn, settings)
    return {
        "enabled": bool(runtime.get("retention_enabled")),
        "policy": retention.RetentionPolicy.from_runtime(
            settings, runtime
        ).to_dict(),
    }


@router.post("/v1/admin/retention/run")
def run_retention_endpoint(
    dry_run: bool = True,
    force: bool = False,
    identity: Identity = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    runtime = sys_settings.get_system_settings(conn, settings)
    if not runtime.get("retention_enabled") and not force:
        raise ApiError(
            409,
            "RETENTION_DISABLED",
            "retention is disabled; pass force=true to run anyway",
        )
    policy = retention.RetentionPolicy.from_runtime(settings, runtime)
    try:
        return retention.run_retention(
            conn,
            policy,
            actor=identity.actor_id,
            dry_run=dry_run,
            object_store=services.objects,
        )
    except Exception as exc:
        raise ApiError(500, "RETENTION_FAILED", str(exc)) from exc


@router.get("/v1/admin/execution/health")
def execution_health(
    identity: Identity = Depends(require_admin),
    services: Services = Depends(get_services),
) -> dict[str, Any]:
    return {
        "adapter": services.execution.name,
        "mode": services.execution.mode,
        "health": services.execution.health(),
    }


@router.post("/v1/admin/graph/rebuild")
def rebuild_graph(
    identity: Identity = Depends(require_admin),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    if not services.graph.enabled:
        return {"enabled": False, "cases": 0}
    try:
        count = services.graph.rebuild_all(conn)
    except GraphUnavailable as exc:
        raise ApiError(
            503,
            "GRAPH_UNAVAILABLE",
            "Neo4j graph projection is unavailable",
            {"error": str(exc)},
        ) from exc
    dirty = _drain_graph_dirty(services)
    return {"enabled": True, "cases": count, "resynced_dirty": dirty}


@router.get("/v1/admin/graph/dirty")
def graph_dirty(
    identity: Identity = Depends(require_admin),
    services: Services = Depends(get_services),
) -> dict[str, Any]:
    return {"enabled": services.graph.enabled, "cases": _graph_dirty_ids(services)}


def _graph_dirty_ids(services: Services) -> list[str]:
    try:
        queue = services.queue
        if not queue.enabled:
            return []
        client = queue.connect()
        return sorted(str(item) for item in client.smembers("soc:graph:dirty"))
    except Exception:
        return []


def _drain_graph_dirty(services: Services) -> int:
    try:
        queue = services.queue
        if not queue.enabled:
            return 0
        client = queue.connect()
        members = sorted(str(item) for item in client.smembers("soc:graph:dirty"))
        if members:
            client.delete("soc:graph:dirty")
        return len(members)
    except Exception:
        return 0
