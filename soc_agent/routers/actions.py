"""Action proposal, approval, execution and rollback routes."""

from __future__ import annotations

import logging
import sqlite3
from typing import Any, NoReturn

from fastapi import APIRouter, Depends, Request

from soc_agent.domain import actions
from soc_agent.domain import api_views
from soc_agent.execution import firewall
from soc_agent.domain import fp_registry
from soc_agent.domain import responder
from soc_agent.domain import rta
from soc_agent import core

from ..auth import (
    Identity,
    require_approver,
    require_executor,
    require_permission,
    require_read,
)
from ..config import Settings
from ..deps import (
    get_db,
    get_services,
    get_settings,
    idempotency_key as idempotency_key_dependency,
    trace_id as trace_id_dependency,
)
from ..errors import ApiError
from ..execution import ActuationRequest
from ..jobs import sync_case_safe
from ..schemas import (
    ActionApproveIn,
    ActionExecuteIn,
    ActionProposeIn,
    ActionRollbackIn,
    NaturalLanguageActionIn,
)
from ..services import Services
from ..services import opa
from ..services.opa import OpaUnavailable

logger = logging.getLogger("soc_agent.actions")
router = APIRouter(tags=["actions"])


def _parse_uuid(value: str, field: str) -> str:
    try:
        return core.parse_uuid(value, field)
    except core.ValidationError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


def _raise_action_error(exc: Exception) -> NoReturn:
    if isinstance(exc, actions.ActionNotFound):
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    if isinstance(exc, actions.CaseClosed):
        raise ApiError(409, "CONFLICT", "case is closed") from exc
    if isinstance(exc, actions.IdempotencyConflict):
        raise ApiError(409, "IDEMPOTENCY_CONFLICT", str(exc)) from exc
    if isinstance(exc, actions.InvalidTransition):
        raise ApiError(409, "CONFLICT", str(exc)) from exc
    if isinstance(exc, actions.PolicyDenied):
        raise ApiError(
            403, "POLICY_DENIED", exc.reason, {"reason": exc.reason}
        ) from exc
    if isinstance(exc, sqlite3.IntegrityError):
        raise ApiError(409, "CONFLICT", "database constraint conflict") from exc
    if isinstance(exc, ValueError):
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc
    raise exc


def _case_claim(conn: Any, case_id: str, claim_id: str) -> tuple[Any, Any]:
    case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        raise ApiError(404, "NOT_FOUND", "case not found")
    claim = conn.execute(
        "SELECT * FROM claims WHERE claim_id = ? AND case_id = ?",
        (claim_id, case_id),
    ).fetchone()
    if claim is None:
        raise ApiError(404, "NOT_FOUND", "claim not found")
    return case, claim


def _action_context(
    conn: Any, action_id: str
) -> tuple[dict[str, Any], Any, Any]:
    item = actions.get_action(conn, action_id)
    if item is None:
        raise ApiError(404, "NOT_FOUND", "action not found")
    case = conn.execute(
        "SELECT * FROM cases WHERE id = ?", (item["case_id"],)
    ).fetchone()
    claim = conn.execute(
        "SELECT * FROM claims WHERE claim_id = ?", (item["claim_id"],)
    ).fetchone()
    if case is None or claim is None:
        raise ApiError(404, "NOT_FOUND", "case or claim not found")
    return item, case, claim


def _opa_guard(
    settings: Settings,
    operation: str,
    action: Any,
    claim: Any,
    case: Any,
    approval: Any,
    risk_tier: str,
) -> dict[str, Any] | None:
    if not settings.opa_enabled:
        return None
    try:
        return opa.decide(settings, operation, action, claim, case, approval)
    except OpaUnavailable as exc:
        if risk_tier in {"L1", "L2"}:
            raise ApiError(
                503,
                "POLICY_UNAVAILABLE",
                "OPA policy engine is unavailable",
                {"error": str(exc)},
            ) from exc
        logger.warning("OPA unavailable for %s action: %s", risk_tier, exc)
        return None


def _sync_case_status(
    conn: Any,
    item: dict[str, Any],
    trace_id: str,
    actor: str,
    *,
    decision: str = "",
) -> None:
    """Mirror action state into the case lifecycle, like the bare handler."""

    action_status = str(item.get("status") or "")
    target: str | None = None
    trigger = "action"
    if decision == "rejected":
        target, trigger = "investigating", "approval_rejected"
    elif action_status == "pending_approval":
        target, trigger = "awaiting_approval", "action_proposed"
    elif action_status == "executed":
        target, trigger = "contained", "execute"
    elif action_status == "failed":
        target, trigger = "investigating", "execute_failed"
    elif action_status == "blocked_by_policy":
        target, trigger = "investigating", "action_blocked"
    elif action_status == "rolled_back":
        target, trigger = "investigating", "rollback"
    if target:
        responder.set_case_status(
            conn,
            str(item["case_id"]),
            target,
            trace_id,
            actor,
            trigger,
        )


def _actuation_request(
    item: dict[str, Any], trace_id: str, *, dry_run: bool = False
) -> ActuationRequest:
    return ActuationRequest(
        action_id=str(item["action_id"]),
        action_type=str(item.get("action_type") or ""),
        target=dict(item.get("target") or {}),
        params=dict(item.get("params") or {}),
        case_id=str(item.get("case_id") or ""),
        trace_id=trace_id,
        ttl_seconds=900,
        idempotency_key=str(item.get("idempotency_key") or ""),
        dry_run=dry_run,
    )


def _actuate_item(
    services: Services,
    item: dict[str, Any],
    trace_id: str,
    *,
    rollback: bool = False,
    dry_run: bool = False,
) -> tuple[dict[str, Any] | None, bool]:
    """Run the real-world side effect for an action.

    Returns ``(payload, ok)``. When no actuator can serve the action type
    (no gateway configured and not a local ``block_ip``), the payload
    reports the failure explicitly so the caller never records a
    phantom execution.
    """
    if services.execution.mode == "gateway":
        request = _actuation_request(item, trace_id, dry_run=dry_run)
        if rollback:
            result = services.execution.rollback(request)
        else:
            result = services.execution.apply(request)
        return result.to_payload(), bool(result.ok)
    if item.get("action_type") == "block_ip":
        func = firewall.actuate_unblock if rollback else firewall.actuate_block
        result = func(
            action_id=item["action_id"],
            target=item.get("target"),
            case_id=item["case_id"],
            trace_id=trace_id,
        )
        return firewall.result_payload(result), bool(result.get("ok"))
    return (
        {
            "ok": False,
            "adapter": "none",
            "mode": "unconfigured",
            "action_id": item["action_id"],
            "target": dict(item.get("target") or {}),
            "ttl_seconds": 0,
            "external_id": None,
            "error": "unsupported_action_without_gateway",
            "details": {"action_type": item.get("action_type")},
        },
        False,
    )


def _mark_action_failed(
    conn: Any,
    item: dict[str, Any],
    trace_id: str,
    actor: str,
    result_payload: dict[str, Any],
    error_text: str,
) -> dict[str, Any]:
    conn.execute(
        "UPDATE actions SET status = 'failed', error = ?, executed_at = NULL,"
        " dry_run = ?, updated_at = ? WHERE action_id = ?",
        (
            error_text[:2000],
            core.canonical_json({"requested": False}),
            core.now_iso(),
            item["action_id"],
        ),
    )
    core.append_audit(
        conn,
        item["case_id"],
        trace_id,
        actor,
        "action.actuated_failed",
        result_payload,
    )
    refreshed = actions.get_action(conn, item["action_id"])
    return refreshed if refreshed is not None else item


def _perform_execution(
    conn: Any,
    services: Services,
    item: dict[str, Any],
    trace_id: str,
    actor: str,
    policy_decision: dict[str, Any] | None,
) -> dict[str, Any]:
    """Execute an approved action: actuate for real first, then record.

    A dry-run pre-check runs the full domain authorization without
    persisting execution, so a policy denial never actuates. Only after
    the external side effect succeeds is the action marked executed;
    an actuation failure marks it failed (retryable) and never leaves a
    phantom ``executed`` row behind.
    """
    actions.execute_action(
        conn,
        item["action_id"],
        actor=actor,
        trace_id=trace_id,
        dry_run=True,
        policy_decision=policy_decision,
    )
    result_payload, ok = _actuate_item(services, item, trace_id)
    if result_payload is not None and not ok:
        error_text = str(result_payload.get("error") or "actuation_failed")
        return _mark_action_failed(
            conn, item, trace_id, actor, result_payload, error_text
        )
    executed = actions.execute_action(
        conn,
        item["action_id"],
        actor=actor,
        trace_id=trace_id,
        dry_run=False,
        policy_decision=policy_decision,
    )
    if result_payload is not None:
        core.append_audit(
            conn,
            item["case_id"],
            trace_id,
            actor,
            "action.actuated",
            result_payload,
        )
    return executed


def _actuate_executed_item(
    conn: Any,
    services: Services,
    item: dict[str, Any] | None,
    trace_id: str,
    actor: str,
) -> dict[str, Any] | None:
    """Actuate an already-executed (domain auto-execute) item.

    Used by proposal paths where the domain layer records execution
    before this router layer can actuate. On actuation failure the item
    is marked failed instead of staying phantom-executed.
    """
    if item is None or item.get("status") != "executed" or item.get("deduplicated"):
        return item
    result_payload, ok = _actuate_item(services, item, trace_id)
    if result_payload is None:
        return item
    if ok:
        core.append_audit(
            conn,
            item["case_id"],
            trace_id,
            actor,
            "action.actuated",
            result_payload,
        )
        return item
    error_text = str(result_payload.get("error") or "actuation_failed")
    return _mark_action_failed(
        conn, item, trace_id, actor, result_payload, error_text
    )


def policy_guard_for(settings: Settings):
    """Adapt ``_opa_guard`` to the callback signature used by domain modules."""

    def guard(
        operation: str,
        action: Any,
        claim: Any,
        case: Any,
        approval: Any,
    ) -> dict[str, Any] | None:
        return _opa_guard(
            settings,
            operation,
            action,
            claim,
            case,
            approval,
            str((action or {}).get("risk_tier") or ""),
        )

    return guard


@router.post("/v1/cases/{case_id}/actions/natural-language", status_code=201)
def propose_natural_language_action(
    case_id: str,
    payload: NaturalLanguageActionIn,
    identity: Identity = Depends(require_permission("action:propose")),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    from soc_agent.domain import llm_config as bare_llm
    from soc_agent.domain import responder as responder_module

    try:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone() is None:
            conn.execute("ROLLBACK")
            raise ApiError(404, "NOT_FOUND", "case not found")
        try:
            item = responder_module.propose_from_instruction(
                conn,
                case_id,
                trace_id,
                payload.text,
                instructed_by=identity.actor_id,
                policy_guard=policy_guard_for(settings),
            )
        except responder_module.InstructionError as exc:
            conn.execute("ROLLBACK")
            raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc
        except bare_llm.LlmNotConfigured as exc:
            conn.execute("ROLLBACK")
            raise ApiError(503, "LLM_NOT_CONFIGURED", str(exc)) from exc
        except bare_llm.LlmError as exc:
            conn.execute("ROLLBACK")
            raise ApiError(502, "PLATFORM_UNAVAILABLE", str(exc)) from exc
        conn.execute("COMMIT")
    except ApiError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        _raise_action_error(exc)
    item = _actuate_executed_item(
        conn, services, item, trace_id, identity.actor_id
    )
    assert item is not None
    if item.get("status") == "failed":
        _sync_case_status(conn, item, trace_id, identity.actor_id)
    sync_case_safe(services, conn, case_id)
    return {
        "case_id": case_id,
        "proposed": True,
        "action": api_views.action_public(item),
    }


@router.post("/v1/cases/{case_id}/actions", status_code=201)
def propose_action(
    case_id: str,
    payload: ActionProposeIn,
    request: Request,
    identity: Identity = Depends(require_permission("action:propose")),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    claim_id = _parse_uuid(payload.claim_id, "claim_id")
    key = idempotency_key_dependency(
        request, body_value=payload.idempotency_key
    )
    case, claim = _case_claim(conn, case_id, claim_id)
    try:
        target = rta.resolve_target(payload.target.model_dump())
    except ValueError as exc:
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc

    spec = {
        "claim_id": claim_id,
        "action_type": payload.action_type,
        "risk_tier": payload.risk_tier,
        "target": target,
        "params": payload.params,
        "rollback_plan": payload.rollback_plan,
        "requested_by": identity.actor_id,
        "idempotency_key": key,
    }
    action_for_policy = {
        **spec,
        "action_id": "",
        "case_id": case_id,
        "status": "proposed",
        "evidence_snapshot_hash": case["evidence_snapshot_hash"],
    }
    policy_decision = _opa_guard(
        settings,
        "propose",
        action_for_policy,
        claim,
        case,
        None,
        payload.risk_tier,
    )
    try:
        item = actions.propose_action(
            conn,
            case_id,
            spec,
            trace_id,
            policy_decision=policy_decision,
            auto_execute=False,
        )
        policy = item.get("policy") or {}
        if (
            item.get("status") == "approved"
            and item.get("risk_tier") == "L2"
            and policy.get("reason") == "l2_auto_evidence_groups"
        ):
            execute_policy = _opa_guard(
                settings,
                "execute",
                item,
                claim,
                case,
                item.get("approval"),
                "L2",
            )
            item = _perform_execution(
                conn,
                services,
                item,
                trace_id,
                identity.actor_id,
                execute_policy,
            )
    except (
        actions.ActionError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    _sync_case_status(conn, item, trace_id, identity.actor_id)
    sync_case_safe(services, conn, case_id)
    return api_views.action_public(item)


@router.get("/v1/actions/{action_id}")
def get_action(
    action_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    item = actions.get_action(conn, action_id)
    if item is None:
        raise ApiError(404, "NOT_FOUND", "action not found")
    return api_views.action_public(item)


@router.post("/v1/actions/{action_id}/approve")
def approve_action(
    action_id: str,
    payload: ActionApproveIn,
    identity: Identity = Depends(require_approver),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    fp_verdict_id: str | None = None
    try:
        item = actions.approve_action(
            conn,
            action_id,
            approver=identity.actor_id,
            decision=payload.decision,
            evidence_snapshot_hash=payload.evidence_snapshot_hash,
            reason=payload.reason,
            trace_id=trace_id,
        )
        if payload.decision == "rejected" and payload.false_positive_registration:
            approval = item.get("approval") or {}
            result = fp_registry.register_false_positive(
                conn,
                case_id=item["case_id"],
                action_id=action_id,
                approval_id=approval["approval_id"],
                approver=identity.actor_id,
                reason=payload.reason,
                ttl_seconds=payload.false_positive_registration.ttl_seconds,
                decided_at=approval.get("decided_at"),
                trace_id=trace_id,
            )
            fp_verdict_id = result["verdict_id"]
            item = actions.get_action(conn, action_id) or item
    except (
        actions.ActionError,
        fp_registry.FPRegistryError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    if payload.decision == "rejected":
        _sync_case_status(
            conn, item, trace_id, identity.actor_id, decision="rejected"
        )
    sync_case_safe(services, conn, item["case_id"])
    public = api_views.action_public(item)
    if fp_verdict_id is not None:
        public["false_positive_verdict_id"] = fp_verdict_id
    return public


@router.post("/v1/actions/{action_id}/execute")
def execute_action(
    action_id: str,
    payload: ActionExecuteIn,
    identity: Identity = Depends(require_executor),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    item, case, claim = _action_context(conn, action_id)
    policy_decision = _opa_guard(
        settings,
        "execute",
        item,
        claim,
        case,
        item.get("approval"),
        str(item["risk_tier"]),
    )
    try:
        if payload.dry_run:
            item = actions.execute_action(
                conn,
                action_id,
                actor=identity.actor_id,
                trace_id=trace_id,
                dry_run=True,
                policy_decision=policy_decision,
            )
        else:
            item = _perform_execution(
                conn, services, item, trace_id, identity.actor_id, policy_decision
            )
    except (
        actions.ActionError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    _sync_case_status(conn, item, trace_id, identity.actor_id)
    sync_case_safe(services, conn, item["case_id"])
    return api_views.action_public(item)


@router.post("/v1/actions/{action_id}/rollback")
def rollback_action(
    action_id: str,
    payload: ActionRollbackIn,
    request: Request,
    identity: Identity = Depends(require_executor),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    key = idempotency_key_dependency(
        request, body_value=payload.idempotency_key
    )
    item, case, _claim = _action_context(conn, action_id)
    already_rolled_back = (
        item.get("status") == "rolled_back" and item.get("rollback_key") == key
    )
    try:
        result_payload: dict[str, Any] | None = None
        if not already_rolled_back:
            if str(case["status"]) == "closed":
                raise ApiError(409, "CONFLICT", "case is closed")
            if item.get("status") not in {"executed", "failed"}:
                raise ApiError(
                    409,
                    "CONFLICT",
                    f"action {action_id} is {item.get('status')},"
                    " not executable/rollbackable",
                )
            if not item.get("rollback_plan"):
                raise ApiError(
                    409, "CONFLICT", f"action {action_id} has no rollback plan"
                )
            result_payload, result_ok = _actuate_item(
                services, item, trace_id, rollback=True
            )
            if result_payload is not None and not result_ok:
                error_text = str(
                    result_payload.get("error") or "unblock_failed"
                )[:2000]
                conn.execute(
                    "UPDATE actions SET error = ?, updated_at = ?"
                    " WHERE action_id = ?",
                    (error_text, core.now_iso(), item["action_id"]),
                )
                core.append_audit(
                    conn,
                    item["case_id"],
                    trace_id,
                    identity.actor_id,
                    "action.unblocked_failed",
                    result_payload,
                )
                refreshed = actions.get_action(conn, item["action_id"])
                if refreshed is not None:
                    item = refreshed
                _sync_case_status(conn, item, trace_id, identity.actor_id)
                sync_case_safe(services, conn, item["case_id"])
                return api_views.action_public(item)
        item = actions.rollback_action(
            conn,
            action_id,
            actor=identity.actor_id,
            reason=payload.reason,
            idempotency_key=key,
            trace_id=trace_id,
        )
        if result_payload is not None and not item.get("deduplicated"):
            result_payload["note"] = "rollback"
            core.append_audit(
                conn,
                item["case_id"],
                trace_id,
                identity.actor_id,
                "action.actuated",
                result_payload,
            )
    except (
        actions.ActionError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    _sync_case_status(conn, item, trace_id, identity.actor_id)
    sync_case_safe(services, conn, item["case_id"])
    return api_views.action_public(item)
