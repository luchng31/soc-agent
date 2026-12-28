#!/usr/bin/env python3
"""Core constants, validation, audit chain and schema bootstrap.

FastAPI in soc_agent.main/routers is the only HTTP layer.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_agent.infra import db as db_backend

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH: Path | str = (
    (os.environ.get("SOC_DB_URL") or "").strip()
    or Path(os.environ.get("SOC_DB_PATH", str(BASE_DIR / "var" / "soc.db")))
)
SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "001_init.sql"
EVIDENCE_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "002_evidence.sql"
ACTION_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "003_actions.sql"
FP_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "004_fp_registry.sql"
AGENT_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "005_agent.sql"
TOOL_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "006_tool_calls.sql"
CASE_OPS_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "007_case_ops.sql"
RETENTION_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "008_retention.sql"
LLM_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "009_llm.sql"
STATUS_SIMPLIFY_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "010_status_simplify.sql"
SYSTEM_SETTINGS_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "011_system_settings.sql"
POSTGRES_SCHEMA_PATH = BASE_DIR / "db" / "postgres" / "001_init.sql"
ZERO_HASH = "0" * 64
SCHEMA_VERSION = 1
VERSION = "0.6.0"
UUID_PATH = r"[0-9a-fA-F-]{36}"

SEVERITIES = {"low", "medium", "high", "critical"}
SOURCE_TYPES = {
    "alert",
    "edr",
    "ndr",
    "waf",
    "identity",
    "asset",
    "threat_intel",
    "sandbox",
    "ticket",
    "knowledge",
    "other",
    "analyst_verdict",
}
TAINTS = {"trusted", "untrusted", "mixed"}
ENTITY_TYPES = {
    "host",
    "user",
    "ip",
    "domain",
    "file",
    "process",
    "cloud_resource",
    "other",
}
ENTITY_ROLES = {"source", "target", "actor", "victim", "related"}
CASE_STATUSES = {
    "new",
    "triaged",
    "investigating",
    "verifying",
    "awaiting_approval",
    "executing",
    "contained",
    "closed",
    "needs_human",
}
CLOSE_ALLOWED_STATUSES = {
    "triaged",
    "investigating",
    "verifying",
    "awaiting_approval",
    "contained",
    "needs_human",
}
RESOLUTIONS = {"true_positive", "false_positive", "duplicate", "risk_accepted", "other"}
RISK_TIERS = {"L0", "L1", "L2", "L3"}

ALERT_FIELDS = {
    "alert_id",
    "source",
    "source_type",
    "rule_id",
    "title",
    "description",
    "severity",
    "observed_at",
    "ingested_at",
    "entities",
    "raw_ref",
    "dedup_key",
    "labels",
    "taint",
}
ENTITY_FIELDS = {"type", "value", "role"}
REQUIRED_ALERT_FIELDS = {
    "alert_id",
    "source",
    "source_type",
    "title",
    "severity",
    "observed_at",
    "entities",
    "raw_ref",
    "dedup_key",
}


class ValidationError(ValueError):
    pass


def now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def parse_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a UUID string")
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise ValidationError(f"{field} must be a valid UUID") from exc


def parse_observed_at(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("observed_at must be an RFC3339 string")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("observed_at must be a valid RFC3339 timestamp") from exc
    if dt.tzinfo is None:
        raise ValidationError("observed_at must include a timezone")
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def require_string(data: dict, field: str, max_len: int) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    if len(value) > max_len:
        raise ValidationError(f"{field} exceeds {max_len} characters")
    return value


def validate_alert(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValidationError("request body must be a JSON object")
    extra = set(data) - ALERT_FIELDS
    if extra:
        raise ValidationError(f"unknown fields: {sorted(extra)}")
    missing = REQUIRED_ALERT_FIELDS - set(data)
    if missing:
        raise ValidationError(f"missing required fields: {sorted(missing)}")

    alert_id = parse_uuid(data["alert_id"], "alert_id")
    source = require_string(data, "source", 128)
    source_type = data["source_type"]
    if not isinstance(source_type, str) or source_type not in SOURCE_TYPES:
        raise ValidationError(f"source_type must be one of {sorted(SOURCE_TYPES)}")
    title = require_string(data, "title", 512)
    severity = data["severity"]
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise ValidationError(f"severity must be one of {sorted(SEVERITIES)}")
    observed_at = parse_observed_at(data["observed_at"])
    raw_ref = require_string(data, "raw_ref", 1024)
    dedup_key = require_string(data, "dedup_key", 512)

    rule_id = data.get("rule_id")
    if rule_id is not None and (not isinstance(rule_id, str) or len(rule_id) > 256):
        raise ValidationError("rule_id must be a string <= 256 characters")

    description = data.get("description")
    if description is not None and (
        not isinstance(description, str) or len(description) > 8000
    ):
        raise ValidationError("description must be a string <= 8000 characters")

    entities = data["entities"]
    if not isinstance(entities, list) or not entities:
        raise ValidationError("entities must be a non-empty array")
    normalized_entities = []
    for index, entity in enumerate(entities):
        if not isinstance(entity, dict):
            raise ValidationError(f"entities[{index}] must be an object")
        extra_entity = set(entity) - ENTITY_FIELDS
        if extra_entity:
            raise ValidationError(
                f"entities[{index}] has unknown fields: {sorted(extra_entity)}"
            )
        entity_type = entity.get("type")
        if not isinstance(entity_type, str) or entity_type not in ENTITY_TYPES:
            raise ValidationError(f"entities[{index}].type is invalid")
        value = entity.get("value")
        if not isinstance(value, str) or not value.strip() or len(value) > 512:
            raise ValidationError(f"entities[{index}].value is invalid")
        role = entity.get("role")
        if role is not None and (not isinstance(role, str) or role not in ENTITY_ROLES):
            raise ValidationError(f"entities[{index}].role is invalid")
        normalized_entities.append(
            {"type": entity_type, "value": value, "role": role}
        )

    labels = data.get("labels", {})
    if not isinstance(labels, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in labels.items()
    ):
        raise ValidationError("labels must be an object of string values")

    taint = data.get("taint", "untrusted")
    if not isinstance(taint, str) or taint not in TAINTS:
        raise ValidationError(f"taint must be one of {sorted(TAINTS)}")

    return {
        "alert_id": alert_id,
        "source": source,
        "source_type": source_type,
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "observed_at": observed_at,
        "entities": normalized_entities,
        "raw_ref": raw_ref,
        "dedup_key": dedup_key,
        "labels": labels,
        "taint": taint,
    }


def connect(db_path: Path | str | None = None) -> Any:
    target = db_path if db_path is not None else DB_PATH
    return db_backend.connect(target)


def _schema_checksum(conn: Any) -> str:
    digest = hashlib.sha256()
    if conn.is_postgres:
        digest.update(POSTGRES_SCHEMA_PATH.read_bytes())
    else:
        for schema_path in (
            SCHEMA_PATH,
            EVIDENCE_SCHEMA_PATH,
            ACTION_SCHEMA_PATH,
            FP_SCHEMA_PATH,
            AGENT_SCHEMA_PATH,
            TOOL_SCHEMA_PATH,
            CASE_OPS_SCHEMA_PATH,
            RETENTION_SCHEMA_PATH,
            LLM_SCHEMA_PATH,
            STATUS_SIMPLIFY_SCHEMA_PATH,
            SYSTEM_SETTINGS_SCHEMA_PATH,
        ):
            digest.update(schema_path.read_bytes())
    return digest.hexdigest()


def _record_schema_stamp(conn: Any) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_meta"
        " (key TEXT PRIMARY KEY, value TEXT)"
    )
    checksum = _schema_checksum(conn)
    conn.execute(
        "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(SCHEMA_VERSION),),
    )
    conn.execute(
        "INSERT INTO schema_meta (key, value) VALUES ('schema_checksum', ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (checksum,),
    )


def _init_postgres_schema(conn: Any) -> None:
    if not POSTGRES_SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {POSTGRES_SCHEMA_PATH}")
    conn.executescript(POSTGRES_SCHEMA_PATH.read_text(encoding="utf-8"))


def init_db(db_path: Path | str | None = None) -> None:
    if not SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {SCHEMA_PATH}")
    conn = connect(db_path)
    try:
        if conn.is_postgres:
            _init_postgres_schema(conn)
        else:
            conn.executescript(SCHEMA_PATH.read_text())
    finally:
        conn.close()


def init_full_db(db_path: Path | str | None = None) -> None:
    """Initialize the local bare-metal, evidence-model and risk-tiered response schemas used by the local app."""
    conn = connect(db_path)
    try:
        if conn.is_postgres:
            _init_postgres_schema(conn)
        else:
            for schema_path in (
                SCHEMA_PATH,
                EVIDENCE_SCHEMA_PATH,
                ACTION_SCHEMA_PATH,
                FP_SCHEMA_PATH,
                AGENT_SCHEMA_PATH,
                TOOL_SCHEMA_PATH,
                CASE_OPS_SCHEMA_PATH,
                RETENTION_SCHEMA_PATH,
                LLM_SCHEMA_PATH,
                STATUS_SIMPLIFY_SCHEMA_PATH,
                SYSTEM_SETTINGS_SCHEMA_PATH,
            ):
                if not schema_path.exists():
                    raise RuntimeError(f"schema not found: {schema_path}")
                conn.executescript(schema_path.read_text(encoding="utf-8"))
        migrate_action_idempotency(conn)
        migrate_case_ops(conn)
        _record_schema_stamp(conn)
    finally:
        conn.close()


def migrate_action_idempotency(conn: Any) -> None:
    """Add risk-tiered response idempotency-conflict columns to legacy databases (idempotent).

    ``payload_hash`` enables 409 IDEMPOTENCY_CONFLICT when a key is replayed
    with a different body; ``rollback_key`` makes rollback replays idempotent.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(actions)")}
    if not columns:
        return
    if "payload_hash" not in columns:
        conn.execute(
            "ALTER TABLE actions ADD COLUMN payload_hash TEXT NOT NULL DEFAULT ''"
        )
    if "rollback_key" not in columns:
        conn.execute("ALTER TABLE actions ADD COLUMN rollback_key TEXT")


def migrate_case_ops(conn: Any) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(cases)")}
    if not columns:
        return
    sla_type = "TIMESTAMPTZ" if conn.is_postgres else "TEXT"
    for name, ddl in (
        ("assignee", "TEXT"),
        ("sla_due_at", sla_type),
        ("tags", "TEXT"),
    ):
        if name not in columns:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {name} {ddl}")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS cases_assignee_idx "
        "ON cases (assignee, updated_at DESC)"
    )
    if not conn.is_postgres:
        conn.executescript(CASE_OPS_SCHEMA_PATH.read_text(encoding="utf-8"))


def append_audit(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    actor: str,
    event_type: str,
    payload: dict,
) -> dict:
    last = conn.execute(
        "SELECT event_seq, event_hash FROM audit_events "
        "WHERE case_id = ? ORDER BY event_seq DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    event_seq = 1 if last is None else int(last["event_seq"]) + 1
    prev_hash = ZERO_HASH if last is None else str(last["event_hash"])
    event = {
        "event_id": str(uuid.uuid4()),
        "trace_id": trace_id,
        "case_id": case_id,
        "event_seq": event_seq,
        "actor": actor,
        "event_type": event_type,
        "occurred_at": now_iso(),
        "payload": payload,
    }
    event_hash = hashlib.sha256(
        (prev_hash + canonical_json(event)).encode("utf-8")
    ).hexdigest()
    conn.execute(
        "INSERT INTO audit_events "
        "(event_id, trace_id, case_id, event_seq, actor, event_type, "
        " occurred_at, payload, prev_hash, event_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            event["event_id"],
            event["trace_id"],
            event["case_id"],
            event["event_seq"],
            event["actor"],
            event["event_type"],
            event["occurred_at"],
            canonical_json(event["payload"]),
            prev_hash,
            event_hash,
        ),
    )
    return {**event, "prev_hash": prev_hash, "event_hash": event_hash}


def verify_chain(rows: list[sqlite3.Row]) -> bool:
    prev = ZERO_HASH
    expected_seq = 1
    for row in rows:
        if int(row["event_seq"]) != expected_seq:
            return False
        if str(row["prev_hash"]) != prev:
            return False
        event = {
            "event_id": row["event_id"],
            "trace_id": row["trace_id"],
            "case_id": row["case_id"],
            "event_seq": int(row["event_seq"]),
            "actor": row["actor"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload"]),
        }
        expected_hash = hashlib.sha256(
            (prev + canonical_json(event)).encode("utf-8")
        ).hexdigest()
        if expected_hash != row["event_hash"]:
            return False
        prev = str(row["event_hash"])
        expected_seq += 1
    return True


def _first_broken_seq(rows: list[sqlite3.Row]) -> int | None:
    """Return the first expected sequence number that fails verification."""

    prev = ZERO_HASH
    expected_seq = 1
    for row in rows:
        if int(row["event_seq"]) != expected_seq:
            return expected_seq
        if str(row["prev_hash"]) != prev:
            return expected_seq
        event = {
            "event_id": row["event_id"],
            "trace_id": row["trace_id"],
            "case_id": row["case_id"],
            "event_seq": int(row["event_seq"]),
            "actor": row["actor"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload"]),
        }
        expected_hash = hashlib.sha256(
            (prev + canonical_json(event)).encode("utf-8")
        ).hexdigest()
        if expected_hash != row["event_hash"]:
            return expected_seq
        prev = str(row["event_hash"])
        expected_seq += 1
    return None


CURSOR_MAX_OFFSET = 100000


def encode_cursor(offset: int) -> str:
    """Encode a page offset as URL-safe base64 of ``offset:<n>``."""

    raw = f"offset:{int(offset)}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(value: str) -> int:
    """Decode and validate a cursor produced by :func:`encode_cursor`."""

    try:
        raw = base64.urlsafe_b64decode(value.encode("ascii")).decode("ascii")
    except (ValueError, UnicodeError) as exc:
        raise ValidationError("cursor is invalid") from exc
    prefix, sep, digits = raw.partition(":")
    if prefix != "offset" or not sep or not digits.isdigit():
        raise ValidationError("cursor is invalid")
    if len(digits) > 6 or int(digits) > CURSOR_MAX_OFFSET:
        raise ValidationError("cursor offset is out of range")
    return int(digits)



def _count_case_rows(conn: sqlite3.Connection, table: str, case_id: str) -> int:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    if exists is None:
        return 0
    row = conn.execute(
        f"SELECT COUNT(*) AS n FROM {table} WHERE case_id = ?", (case_id,)
    ).fetchone()
    return int(row["n"])


def case_dict(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    keys = set(row.keys())
    item = {
        "case_id": row["id"],
        "title": row["title"],
        "status": row["status"],
        "severity": row["severity"],
        "state_version": int(row["state_version"]) if "state_version" in keys else 1,
        "alert_count": _count_case_rows(conn, "alerts", row["id"]),
        "evidence_count": _count_case_rows(conn, "evidence", row["id"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if row["scenario_id"] is not None:
        item["scenario_id"] = row["scenario_id"]
    if "evidence_snapshot_hash" in keys and row["evidence_snapshot_hash"]:
        item["evidence_snapshot_hash"] = row["evidence_snapshot_hash"]
    if "resolution" in keys and row["resolution"] is not None:
        item["resolution"] = row["resolution"]
    if "closed_at" in keys and row["closed_at"] is not None:
        item["closed_at"] = row["closed_at"]
    if "assignee" in keys:
        item["assignee"] = row["assignee"]
    if "sla_due_at" in keys:
        item["sla_due_at"] = row["sla_due_at"]
    if "tags" in keys:
        try:
            item["tags"] = json.loads(row["tags"]) if row["tags"] else []
        except (TypeError, ValueError):
            item["tags"] = []
    return item


