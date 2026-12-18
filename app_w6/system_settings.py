"""DB-persisted runtime switches edited from the 系统设置 panel.

One settings row mirrors the ``system_settings`` table.  Ingestion reads
these values at call time so operators can toggle automatic investigation
and automatic multi-agent runs without restarting the process.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .config import Settings

FIELDS = (
    "auto_investigation",
    "agent_auto_run",
    "auto_daily_limit",
    "firewall_mode",
    "retention_enabled",
    "retention_closed_case_days",
    "retention_tool_error_days",
)

FIREWALL_MODES = ("simulated", "dry-run", "iptables")


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _int_or(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def get_system_settings(conn: Any, settings: Settings) -> dict[str, Any]:
    """Return persisted switches, falling back to env defaults when unset."""

    defaults = {
        "auto_investigation": bool(settings.auto_investigation),
        "agent_auto_run": False,
        "auto_daily_limit": 0,
        "firewall_mode": "simulated",
        "retention_enabled": bool(settings.retention_enabled),
        "retention_closed_case_days": int(settings.retention_closed_case_days),
        "retention_tool_error_days": int(settings.retention_tool_error_days),
        "updated_at": None,
        "updated_by": None,
        "_persisted": False,
    }
    try:
        row = conn.execute(
            "SELECT auto_investigation, agent_auto_run, auto_daily_limit, "
            "firewall_mode, retention_enabled, retention_closed_case_days, "
            "retention_tool_error_days, updated_at, updated_by "
            "FROM system_settings WHERE id = 1"
        ).fetchone()
    except sqlite3.Error:
        return defaults
    except Exception:
        return defaults
    if row is None:
        return defaults
    keys = (
        "auto_investigation",
        "agent_auto_run",
        "auto_daily_limit",
        "firewall_mode",
        "retention_enabled",
        "retention_closed_case_days",
        "retention_tool_error_days",
        "updated_at",
        "updated_by",
    )
    result = dict(defaults)
    for key in keys:
        try:
            value = row[key]
        except Exception:
            continue
        if value is None:
            continue
        if key in ("auto_investigation", "agent_auto_run", "retention_enabled"):
            result[key] = _to_bool(value)
        elif key == "firewall_mode":
            mode = str(value).strip().lower()
            result[key] = mode if mode in FIREWALL_MODES else "simulated"
        elif key in (
            "auto_daily_limit",
            "retention_closed_case_days",
            "retention_tool_error_days",
        ):
            result[key] = max(0, _int_or(value, int(result[key])))
        else:
            result[key] = value
    result["_persisted"] = True
    return result


def validate_patch(body: dict[str, Any]) -> dict[str, Any]:
    extra = sorted(set(body) - set(FIELDS))
    if extra:
        raise ValueError(f"unknown fields: {extra}")
    normalized: dict[str, Any] = {}
    for field in ("auto_investigation", "agent_auto_run", "retention_enabled"):
        if field in body:
            if not isinstance(body[field], bool):
                raise ValueError(f"{field} must be a boolean")
            normalized[field] = body[field]
    if "firewall_mode" in body:
        mode = str(body["firewall_mode"] or "").strip().lower()
        if mode not in FIREWALL_MODES:
            raise ValueError(
                "firewall_mode must be simulated, dry-run or iptables"
            )
        normalized["firewall_mode"] = mode
    for field in (
        "auto_daily_limit",
        "retention_closed_case_days",
        "retention_tool_error_days",
    ):
        if field in body:
            value = body[field]
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{field} must be an integer")
            if not 0 <= value <= 3650:
                raise ValueError(f"{field} must be between 0 and 3650")
            normalized[field] = value
    return normalized


def save_system_settings(
    conn: Any, settings: Settings, patch: dict[str, Any], actor: str
) -> dict[str, Any]:
    normalized = validate_patch(patch)
    current = get_system_settings(conn, settings)
    merged = {key: current[key] for key in FIELDS}
    merged.update(normalized)
    conn.execute(
        "INSERT INTO system_settings (id, auto_investigation, agent_auto_run, "
        "auto_daily_limit, firewall_mode, retention_enabled, "
        "retention_closed_case_days, retention_tool_error_days, "
        "updated_at, updated_by) "
        "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET "
        "auto_investigation = excluded.auto_investigation, "
        "agent_auto_run = excluded.agent_auto_run, "
        "auto_daily_limit = excluded.auto_daily_limit, "
        "firewall_mode = excluded.firewall_mode, "
        "retention_enabled = excluded.retention_enabled, "
        "retention_closed_case_days = excluded.retention_closed_case_days, "
        "retention_tool_error_days = excluded.retention_tool_error_days, "
        "updated_at = excluded.updated_at, "
        "updated_by = excluded.updated_by",
        (
            1 if merged["auto_investigation"] else 0,
            1 if merged["agent_auto_run"] else 0,
            int(merged["auto_daily_limit"]),
            str(merged["firewall_mode"]),
            1 if merged["retention_enabled"] else 0,
            int(merged["retention_closed_case_days"]),
            int(merged["retention_tool_error_days"]),
            _now_iso(),
            actor,
        ),
    )
    try:
        conn.commit()
    except Exception:
        pass
    return get_system_settings(conn, settings)


def _now_iso() -> str:
    from app_bare import server as core

    return core.now_iso()
