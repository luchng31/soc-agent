"""Playbook library endpoints backing the 规则编排 panel.

The library itself lives in ``soc_agent.domain.playbooks``; this router exposes it on
the target-stack API with the same response contract as the bare app.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from soc_agent.domain import playbooks as playbooks_module

from ..auth import Identity, require_read
from ..errors import ApiError

router = APIRouter(tags=["playbooks"])


@router.get("/v1/playbooks")
def list_playbooks(
    identity: Identity = Depends(require_read),
) -> dict[str, Any]:
    entries, errors = playbooks_module.scan_playbooks()
    items = [{"file": entry["file"], **entry["playbook"]} for entry in entries]
    return {
        "directory": playbooks_module.PLAYBOOK_DIR.name,
        "count": len(items),
        "playbooks": items,
        "errors": errors,
    }


@router.get("/v1/playbooks/match")
def match_playbooks(
    rule_id: str = "",
    title: str = "",
    description: str = "",
    source_type: str = "",
    identity: Identity = Depends(require_read),
) -> dict[str, Any]:
    rule_id = rule_id.strip()
    title = title.strip()
    description = description.strip()
    if not (rule_id or title or description):
        raise ApiError(
            400,
            "VALIDATION_ERROR",
            "one of rule_id, title or description is required",
        )
    alert = {
        "alert_id": "playbook-dry-run",
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "source_type": source_type.strip(),
    }
    matched = playbooks_module.match_playbooks([alert])
    return {
        "matched": matched,
        "policy": playbooks_module.playbook_policy(matched),
    }
