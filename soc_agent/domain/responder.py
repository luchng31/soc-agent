"""Agent responder: turn the analyst verdict into a bounded action proposal.

The model never executes anything.  It only *proposes* an action based on a
claim the deterministic CEV already marked ``supported``; the Risk-Tiered
Authorization (RTA) layer then decides whether the proposal is auto-approved
(L1 reversible, multi-source), must wait for a human (L2), or is blocked.
Execution remains a deterministic, audited side effect.

The case status is advanced by this module after the proposal, so the operator
never has to click status buttons: pending -> ``awaiting_approval``, executed
-> ``contained``.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from soc_agent.domain import actions
from soc_agent.domain.evidence import entity_key
from soc_agent.core import append_audit, now_iso

RESPONDER_AGENT = "responder"

TARGET_TYPE_BY_ACTION = {
    "block_ip": "ip",
    "isolate_host": "host",
    "disable_user": "user",
    "quarantine_file": "file",
    "open_ticket": "other",
    "notify": "other",
}
RISK_BY_ACTION = {
    "block_ip": "L1",
    "quarantine_file": "L1",
    "isolate_host": "L2",
    "disable_user": "L2",
    "open_ticket": "L0",
    "notify": "L0",
}
ROLLBACK_BY_ACTION = {
    "block_ip": {"action": "unblock_ip"},
    "quarantine_file": {"action": "restore_file"},
    "isolate_host": {"action": "unisolate_host"},
    "disable_user": {"action": "enable_user"},
}


def _latest_llm_analysis(conn: sqlite3.Connection, case_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT payload FROM audit_events WHERE case_id = ? "
        "AND event_type = 'investigate.llm_analysis' "
        "ORDER BY event_seq DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    if row is None:
        return None
    try:
        payload = json.loads(row["payload"])
    except (TypeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _supported_claims(conn: sqlite3.Connection, case_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT c.claim_id, c.text FROM claims c "
        "WHERE c.case_id = ? AND c.status = 'supported' "
        "ORDER BY c.created_at, c.claim_id",
        (case_id,),
    ).fetchall()


def _claim_entities(conn: sqlite3.Connection, claim_id: str) -> set[str]:
    return {
        str(row["entity_key"])
        for row in conn.execute(
            "SELECT entity_key FROM claim_entities WHERE claim_id = ?",
            (claim_id,),
        ).fetchall()
    }


def _choose_claim(
    conn: sqlite3.Connection,
    claims: list[sqlite3.Row],
    target_type: str,
    target_value: str,
) -> sqlite3.Row | None:
    if not claims:
        return None
    wanted = entity_key(target_type, target_value)
    for claim in claims:
        if wanted in _claim_entities(conn, str(claim["claim_id"])):
            return claim
    return claims[0]


def set_case_status(
    conn: sqlite3.Connection,
    case_id: str,
    to_status: str,
    trace_id: str,
    actor: str,
    trigger: str,
) -> None:
    row = conn.execute("SELECT status FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None or str(row["status"]) == to_status:
        return
    previous = str(row["status"])
    conn.execute(
        "UPDATE cases SET status = ?, updated_at = ?, "
        "state_version = state_version + 1 WHERE id = ?",
        (to_status, now_iso(), case_id),
    )
    append_audit(
        conn,
        case_id,
        trace_id,
        actor,
        "case.status_changed",
        {"from": previous, "to": to_status, "trigger": trigger},
    )


def propose_from_investigation(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    actor: str = "agent:responder",
    policy_guard: Any | None = None,
) -> dict[str, Any] | None:
    """Propose the model-recommended action, if any, and advance case status.

    Returns the proposal result (or ``None`` when there is nothing to propose).
    A failure inside the proposal never breaks the investigation: it is audited
    and the case stays in its current stage.
    """

    analysis = _latest_llm_analysis(conn, case_id)
    if not analysis or not analysis.get("ok"):
        return None
    recommendation = analysis.get("recommendation") or {}
    if not isinstance(recommendation, dict):
        return None
    action_type = str(recommendation.get("action") or "").strip()
    if action_type in {"", "none"}:
        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "responder.proposal",
            {"action": "none", "reason": recommendation.get("reason")},
        )
        return None
    if action_type not in TARGET_TYPE_BY_ACTION:
        return None
    raw_target = recommendation.get("target")
    if isinstance(raw_target, dict):
        target_type = str(raw_target.get("type") or "").strip()
        target_value = str(raw_target.get("value") or "").strip()
    else:
        target_type = TARGET_TYPE_BY_ACTION[action_type]
        target_value = str(raw_target or "").strip()
    if not target_value:
        return None

    claims = _supported_claims(conn, case_id)
    claim = _choose_claim(conn, claims, target_type, target_value)
    if claim is None:
        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "responder.proposal",
            {
                "action": action_type,
                "target": {"type": target_type, "value": target_value},
                "skipped": "no_supported_claim",
            },
        )
        return None

    spec = {
        "claim_id": str(claim["claim_id"]),
        "action_type": action_type,
        "risk_tier": RISK_BY_ACTION[action_type],
        "target": {"type": target_type, "value": target_value},
        "params": {"source": "agent:responder", "trace_id": trace_id},
        "rollback_plan": ROLLBACK_BY_ACTION.get(action_type),
        "requested_by": actor,
        "idempotency_key": f"agent-respond:{case_id}:{trace_id}",
    }
    try:
        item = actions.propose_action(
            conn, case_id, spec, trace_id, policy_guard=policy_guard
        )
    except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "responder.proposal_failed",
            {"action": action_type, "error": str(exc)[:500]},
        )
        return None

    status = str(item.get("status") or "")
    if status == "pending_approval":
        set_case_status(
            conn, case_id, "awaiting_approval", trace_id, actor, "agent_proposal"
        )
    elif status == "approved" and str(item.get("risk_tier")) == "L1":
        try:
            executed = actions.execute_action(
                conn,
                str(item["action_id"]),
                actor=actor,
                trace_id=trace_id,
                policy_guard=policy_guard,
            )
            item = executed
            set_case_status(conn, case_id, "contained", trace_id, actor, "agent_auto_execute")
        except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
            append_audit(
                conn,
                case_id,
                trace_id,
                actor,
                "responder.proposal_failed",
                {"action": action_type, "error": str(exc)[:500]},
            )
    elif status == "executed":
        set_case_status(conn, case_id, "contained", trace_id, actor, "agent_auto_execute")

    append_audit(
        conn,
        case_id,
        trace_id,
        actor,
        "responder.proposal",
        {
            "action_id": item.get("action_id"),
            "action_type": action_type,
            "risk_tier": item.get("risk_tier"),
            "target": {"type": target_type, "value": target_value},
            "claim_id": str(claim["claim_id"]),
            "status": item.get("status"),
            "reason": recommendation.get("reason"),
        },
    )
    return item


class InstructionError(ValueError):
    """The instruction could not be turned into a valid action proposal."""


_INSTRUCTION_SYSTEM_PROMPT = (
    "You parse a human operator's natural-language containment instruction "
    "for a SOC case into one structured action. Reply with a single JSON "
    "object only, no markdown, no explanation. Fields: "
    '"action_type" (one of: '
    + ", ".join(sorted(TARGET_TYPE_BY_ACTION))
    + '), "target_value" (exact host/user/ip/file/other value from the '
    'instruction or the supported claims), "claim_id" (id of the supported '
    'claim that justifies the action), "reason" (short explanation). '
    "If the instruction does not clearly ask for a containment action, "
    'use "action_type": "none".'
)


def _parse_instruction_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start < 0 or end <= start:
        raise InstructionError("model output contains no JSON object")
    try:
        parsed = json.loads(cleaned[start : end + 1])
    except ValueError as exc:
        raise InstructionError(f"model output is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InstructionError("model output is not a JSON object")
    return parsed


def propose_from_instruction(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    text: str,
    instructed_by: str = "",
    policy_guard: Any | None = None,
) -> dict[str, Any]:
    """Turn a natural-language operator instruction into an agent proposal.

    The model only translates the instruction into structured fields; the
    action is then validated (known action, target type fixed by the action
    catalog, grounded on a CEV-supported claim) and goes through the same
    RTA propose/execute path as model-recommended actions.
    """

    from soc_agent.domain import llm_config as llm_module

    instruction = text.strip()
    if not instruction:
        raise InstructionError("instruction text is required")
    claims = _supported_claims(conn, case_id)
    if not claims:
        raise InstructionError(
            "no supported claim exists yet; verify a claim before instructing an action"
        )
    claim_lines = []
    for claim in claims:
        entities = ", ".join(sorted(_claim_entities(conn, str(claim["claim_id"]))))
        claim_lines.append(
            f"- {claim['claim_id']}: {str(claim['text'])[:200]}"
            + (f" [entities: {entities}]" if entities else "")
        )
    messages = [
        {"role": "system", "content": _INSTRUCTION_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Supported claims:\n" + "\n".join(claim_lines) + "\n\n"
                f"Operator instruction: {instruction[:2000]}"
            ),
        },
    ]
    result = llm_module.chat(conn, messages, max_tokens=1024)
    parsed = _parse_instruction_json(str(result.get("text") or ""))
    action_type = str(parsed.get("action_type") or "").strip()
    if action_type in {"", "none"}:
        raise InstructionError("instruction does not describe a containment action")
    if action_type not in TARGET_TYPE_BY_ACTION:
        raise InstructionError(f"unsupported action_type: {action_type}")
    target_type = TARGET_TYPE_BY_ACTION[action_type]
    target_value = str(parsed.get("target_value") or "").strip()
    if not target_value or len(target_value) > 512:
        raise InstructionError("instruction does not name a valid action target")

    claim = None
    wanted_claim = str(parsed.get("claim_id") or "").strip()
    for candidate in claims:
        if str(candidate["claim_id"]) == wanted_claim:
            claim = candidate
            break
    if claim is None:
        claim = _choose_claim(conn, claims, target_type, target_value)
    if claim is None:
        raise InstructionError("no supported claim justifies this action")

    spec = {
        "claim_id": str(claim["claim_id"]),
        "action_type": action_type,
        "risk_tier": RISK_BY_ACTION[action_type],
        "target": {"type": target_type, "value": target_value},
        "params": {
            "source": "agent:instruction",
            "instruction": instruction[:500],
            "instructed_by": instructed_by,
            "trace_id": trace_id,
        },
        "rollback_plan": ROLLBACK_BY_ACTION.get(action_type),
        "requested_by": "agent:responder",
        "idempotency_key": f"agent-instruct:{case_id}:{trace_id}",
    }
    item = actions.propose_action(
        conn, case_id, spec, trace_id, policy_guard=policy_guard
    )
    status = str(item.get("status") or "")
    if status == "pending_approval":
        set_case_status(
            conn, case_id, "awaiting_approval", trace_id, "agent:responder", "agent_instruction"
        )
    elif status == "approved" and str(item.get("risk_tier")) == "L1":
        try:
            item = actions.execute_action(
                conn,
                str(item["action_id"]),
                actor="agent:responder",
                trace_id=trace_id,
                policy_guard=policy_guard,
            )
            set_case_status(conn, case_id, "contained", trace_id, "agent:responder", "agent_instruction_execute")
        except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
            append_audit(
                conn, case_id, trace_id, "agent:responder",
                "responder.instruction_failed",
                {"action": action_type, "error": str(exc)[:500]},
            )
    elif status == "executed":
        set_case_status(conn, case_id, "contained", trace_id, "agent:responder", "agent_instruction_execute")

    append_audit(
        conn,
        case_id,
        trace_id,
        "agent:responder",
        "responder.instruction",
        {
            "action_id": item.get("action_id"),
            "action_type": action_type,
            "risk_tier": item.get("risk_tier"),
            "target": {"type": target_type, "value": target_value},
            "claim_id": str(claim["claim_id"]),
            "status": item.get("status"),
            "instructed_by": instructed_by,
            "instruction": instruction[:500],
            "reason": str(parsed.get("reason") or "")[:500],
        },
    )
    return item
