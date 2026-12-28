"""Playbook library: pluggable per-scenario investigation/response packages.

A playbook ("技能包") is a self-contained flow package in ``playbooks/*.json``:
match rules that tie it to alert semantics, an LLM domain-context block that
specialises the analyst prompt, and a response policy used to grade the model's
recommendation.  The orchestration skeleton stays uniform — the library only
injects context and grades advice, it never branches the flow.

Loading scans the directory at call time; malformed files are skipped loudly
(stderr) so adding a broken package cannot take the investigation down.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from soc_agent.core import BASE_DIR

PLAYBOOK_DIR = BASE_DIR / "playbooks"
REQUIRED_FIELDS = ("id", "name", "version", "match", "investigation", "response")
REQUIRED_RESPONSE_FIELDS = ("recommended_action", "risk_tier")
ACTIONS = {"none", "monitor", "block_ip", "isolate_host", "quarantine_file"}
RISK_TIERS = {"L0", "L1", "L2", "L3"}


def load_playbooks(directory: Path | None = None) -> list[dict[str, Any]]:
    """Load and validate every ``*.json`` playbook in *directory*."""

    entries, _ = scan_playbooks(directory)
    return [entry["playbook"] for entry in entries]


def scan_playbooks(
    directory: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Validate the library and report skipped files alongside the loaded ones.

    Returns ``(entries, errors)`` where each entry is ``{"file", "playbook"}``
    and each error is ``{"file", "error"}``.  A broken package is skipped, not
    fatal, so the operator UI can show it without taking investigation down.
    """

    base = directory if directory is not None else PLAYBOOK_DIR
    entries: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    if not base.exists():
        return entries, errors
    seen_ids: set[str] = set()
    for path in sorted(base.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            _validate(data, path)
            if str(data["id"]) in seen_ids:
                raise ValueError("duplicate playbook id in library")
            seen_ids.add(str(data["id"]))
        except (ValueError, OSError, re.error) as exc:
            print(f"playbooks: skipping {path.name}: {exc}", file=sys.stderr)
            errors.append({"file": path.name, "error": str(exc)})
            continue
        entries.append({"file": path.name, "playbook": data})
    return entries, errors


def _validate(data: Any, path: Path) -> None:
    if not isinstance(data, dict):
        raise ValueError("top-level value is not an object")
    missing = [field for field in REQUIRED_FIELDS if field not in data]
    if missing:
        raise ValueError(f"missing fields: {', '.join(missing)}")
    match = data["match"]
    if not isinstance(match, dict) or not (
        isinstance(match.get("rule_ids"), list) or isinstance(match.get("patterns"), list)
    ):
        raise ValueError("match must provide rule_ids and/or patterns lists")
    for pattern in match.get("patterns") or []:
        re.compile(pattern)
    response = data["response"]
    if not isinstance(response, dict):
        raise ValueError("response must be an object")
    missing = [field for field in REQUIRED_RESPONSE_FIELDS if field not in response]
    if missing:
        raise ValueError(f"response missing fields: {', '.join(missing)}")
    action = str(response["recommended_action"])
    if action not in ACTIONS:
        raise ValueError(f"unknown recommended_action: {action}")
    if str(response["risk_tier"]) not in RISK_TIERS:
        raise ValueError(f"unknown risk_tier: {response['risk_tier']}")
    if not data["id"]:
        raise ValueError("playbook id must be non-empty")


def match_playbooks(
    alerts: list[dict[str, Any]],
    playbooks: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Match alerts against the library; return one entry per hit playbook.

    Matching order per playbook: exact ``rule_id`` hits first, then regex
    patterns over ``title`` + ``description``.  Multiple alerts hitting the
    same playbook aggregate into one entry.
    """

    library = playbooks if playbooks is not None else load_playbooks()
    matched: dict[str, dict[str, Any]] = {}
    for playbook in library:
        rule_ids = {str(item) for item in playbook["match"].get("rule_ids") or []}
        patterns = playbook["match"].get("patterns") or []
        source_types = {
            str(item).strip()
            for item in (playbook["match"].get("source_types") or [])
            if str(item).strip()
        }
        compiled = []
        for pattern in patterns:
            try:
                compiled.append(re.compile(pattern))
            except re.error:
                continue
        hits: list[dict[str, str]] = []
        for alert in alerts:
            alert_source = str(alert.get("source_type") or "").strip()
            # A declared source_types list scopes the playbook to those feeds;
            # alerts without a source_type (dry-run/callers) stay unconstrained.
            if source_types and alert_source and alert_source not in source_types:
                continue
            alert_rule = str(alert.get("rule_id") or "")
            if alert_rule and alert_rule in rule_ids:
                hits.append(
                    {"alert_id": str(alert.get("alert_id") or ""), "rule_id": alert_rule}
                )
                continue
            haystack = f"{alert.get('title') or ''}\n{alert.get('description') or ''}"
            for regex in compiled:
                if regex.search(haystack):
                    hits.append(
                        {
                            "alert_id": str(alert.get("alert_id") or ""),
                            "pattern": regex.pattern,
                        }
                    )
                    break
        if not hits:
            continue
        matched[str(playbook["id"])] = {
            "id": str(playbook["id"]),
            "name": str(playbook["name"]),
            "version": int(playbook["version"]),
            "matched_by": hits,
            "response": playbook["response"],
        }
    return [matched[key] for key in sorted(matched)]


def playbook_llm_context(matched: list[dict[str, Any]]) -> str:
    """Render the domain-context block for the analyst system prompt."""

    if not matched:
        return ""
    library = {str(pb["id"]): pb for pb in load_playbooks()}
    blocks: list[str] = []
    for entry in matched:
        playbook = library.get(entry["id"], {})
        investigation = playbook.get("investigation") or {}
        context = str(investigation.get("llm_context") or "").strip()
        if context:
            blocks.append(context)
    if not blocks:
        return ""
    return "\n".join(blocks)


def playbook_policy(matched: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Aggregate response policy for grading a model recommendation.

    ``actions`` lists every recommended action across hit playbooks (a case may
    span scenarios); ``escalation_hints`` carries the human-review guidance.
    """

    if not matched:
        return None
    actions: list[str] = []
    risk_tiers: list[str] = []
    hints: list[str] = []
    for entry in matched:
        response = entry.get("response") or {}
        action = str(response.get("recommended_action") or "")
        if action and action not in actions:
            actions.append(action)
        tier = str(response.get("risk_tier") or "")
        if tier and tier not in risk_tiers:
            risk_tiers.append(tier)
        hint = str(response.get("escalation_hint") or "").strip()
        if hint and hint not in hints:
            hints.append(hint)
    return {
        "actions": actions,
        "risk_tiers": risk_tiers,
        "escalation_hints": hints,
    }


def grade_recommendation(
    matched: list[dict[str, Any]], recommendation: Any
) -> str | None:
    """Return ``on_policy``/``off_policy`` for a model recommendation, or None."""

    policy = playbook_policy(matched)
    if policy is None or not isinstance(recommendation, dict):
        return None
    action = str(recommendation.get("action") or "").strip()
    if not action:
        return None
    return "on_policy" if action in policy["actions"] else "off_policy"
