"""Model configuration endpoints backing the 模型配置 panel.

Persistence and validation live in ``soc_agent.domain.llm_config``; this router exposes them
on the target-stack API with the masked-config contract used by the web UI.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from soc_agent.domain import llm_config as llm_module

from ..auth import Identity, require_analyst
from ..deps import get_db
from ..errors import ApiError

router = APIRouter(tags=["llm"])


@router.get("/v1/llm/config")
def get_llm_config(
    identity: Identity = Depends(require_analyst),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    return llm_module.masked_config(llm_module.get_config(conn))


@router.post("/v1/llm/config")
def save_llm_config(
    body: dict[str, Any],
    identity: Identity = Depends(require_analyst),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    extra = sorted(set(body) - set(llm_module.CONFIG_FIELDS))
    if extra:
        raise ApiError(400, "VALIDATION_ERROR", f"unknown fields: {extra}")
    try:
        return llm_module.save_config(conn, body, identity.actor_id)
    except ValueError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


@router.post("/v1/llm/test")
def test_llm_connection(
    identity: Identity = Depends(require_analyst),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    return llm_module.test_connection(conn)
