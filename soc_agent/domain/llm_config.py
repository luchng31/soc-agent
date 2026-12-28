"""OpenAI-compatible LLM client and panel-editable model configuration.

This module backs the ``模型配置`` page: one mutable ``llm_config`` row holds
``base_url``/``api_key``/``model``/``user_agent`` plus generation knobs, and
``chat()`` posts a single chat-completion request with ``urllib`` (no external
dependencies, matching the bare app).  ``analyze_case()`` asks the model for a
strict JSON verdict and performs at most one repair round-trip, mirroring the
``soc_agent`` agent semantics without pydantic.

Config semantics
----------------

* ``api_key`` is read only from the ``SOC_LLM_API_KEY`` environment
  variable and is never persisted to the database; every HTTP response
  masks it via :func:`masked_config`.  The legacy ``api_key`` column is
  kept blank and any previously stored value is ignored.
* ``analysis_mode`` selects how ``investigator.run_investigation`` produces its
  analyst conclusion: ``simulated`` keeps the deterministic evidence flow only,
  ``llm`` forces the model call, ``auto`` uses the model only when ``enabled``,
  ``base_url``, ``api_key`` and ``model`` are all set.  A failing model call
  never aborts the investigation: it degrades to the deterministic flow and
  records the failure in the audit trail.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from typing import Any

from soc_agent.core import canonical_json, now_iso

DEFAULT_USER_AGENT = "soc-agent-bare/0.2"
# The analyst verdict (summary + up to 3 claims + recommendation) ran to ~1086
# output tokens on a 36-evidence case; 1024 truncated mid-JSON and forced a
# wasted round-trip. 2048 leaves headroom for the richest platform context.
DEFAULT_MAX_TOKENS = 2048
CONFIG_FIELDS = (
    "base_url",
    "api_key",
    "model",
    "user_agent",
    "temperature",
    "max_tokens",
    "timeout_seconds",
    "json_mode",
    "analysis_mode",
    "enabled",
)
ANALYSIS_MODES = ("auto", "simulated", "llm")
CHAT_TIMEOUT_FLOOR = 1
CHAT_TIMEOUT_CEILING = 300
_MAX_REPAIR_ATTEMPTS = 2


class LlmError(Exception):
    """A chat-completion request failed."""


class LlmNotConfigured(LlmError):
    """LLM analysis is requested but ``base_url``/``api_key``/``model`` are missing."""


# ---------------------------------------------------------------------------
# configuration row
# ---------------------------------------------------------------------------


def _env_api_key() -> str:
    return (os.environ.get("SOC_LLM_API_KEY") or "").strip()


def get_config(conn: sqlite3.Connection) -> dict[str, Any]:
    """Return the ``llm_config`` row with normalized types.

    ``api_key`` always comes from the environment, never from the row.
    """

    row = conn.execute(
        "SELECT base_url, api_key, model, user_agent, temperature, max_tokens, "
        "timeout_seconds, json_mode, analysis_mode, enabled, updated_at, updated_by "
        "FROM llm_config WHERE id = 1"
    ).fetchone()
    if row is None:
        return {
            "base_url": "",
            "api_key": _env_api_key(),
            "model": "",
            "user_agent": DEFAULT_USER_AGENT,
            "temperature": 0.2,
            "max_tokens": DEFAULT_MAX_TOKENS,
            "timeout_seconds": 60,
            "json_mode": True,
            "analysis_mode": "auto",
            "enabled": False,
            "updated_at": None,
            "updated_by": None,
        }
    return {
        "base_url": str(row["base_url"] or ""),
        "api_key": _env_api_key(),
        "model": str(row["model"] or ""),
        "user_agent": str(row["user_agent"] or DEFAULT_USER_AGENT),
        "temperature": float(row["temperature"]),
        "max_tokens": int(row["max_tokens"]),
        "timeout_seconds": int(row["timeout_seconds"]),
        "json_mode": bool(row["json_mode"]),
        "analysis_mode": str(row["analysis_mode"]),
        "enabled": bool(row["enabled"]),
        "updated_at": row["updated_at"],
        "updated_by": row["updated_by"],
    }


def masked_config(config: dict[str, Any]) -> dict[str, Any]:
    """Return the config safe for HTTP responses: the api key is masked."""

    result = dict(config)
    key = str(config.get("api_key") or "")
    if key:
        result["api_key"] = "***" + key[-4:] if len(key) > 4 else "***"
        result["api_key_set"] = True
    else:
        result["api_key"] = ""
        result["api_key_set"] = False
    return result


def _validate_patch(patch: dict[str, Any]) -> dict[str, Any]:
    """Validate a config patch and return normalized fields to store."""

    normalized: dict[str, Any] = {}
    if "base_url" in patch:
        base_url = str(patch["base_url"] or "").strip()
        if base_url and not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        normalized["base_url"] = base_url
    if "api_key" in patch:
        normalized["api_key"] = str(patch["api_key"] or "")
    if "model" in patch:
        normalized["model"] = str(patch["model"] or "").strip()
    if "user_agent" in patch:
        normalized["user_agent"] = str(patch["user_agent"] or "").strip()
        if len(normalized["user_agent"]) > 256:
            raise ValueError("user_agent must be at most 256 characters")
    if "temperature" in patch:
        value = patch["temperature"]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("temperature must be a number")
        if not 0 <= float(value) <= 2:
            raise ValueError("temperature must be between 0 and 2")
        normalized["temperature"] = float(value)
    if "max_tokens" in patch:
        value = patch["max_tokens"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("max_tokens must be an integer")
        if not 1 <= value <= 65536:
            raise ValueError("max_tokens must be between 1 and 65536")
        normalized["max_tokens"] = value
    if "timeout_seconds" in patch:
        value = patch["timeout_seconds"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("timeout_seconds must be an integer")
        if not CHAT_TIMEOUT_FLOOR <= value <= CHAT_TIMEOUT_CEILING:
            raise ValueError(
                f"timeout_seconds must be between {CHAT_TIMEOUT_FLOOR} and "
                f"{CHAT_TIMEOUT_CEILING}"
            )
        normalized["timeout_seconds"] = value
    if "json_mode" in patch:
        normalized["json_mode"] = bool(patch["json_mode"])
    if "enabled" in patch:
        normalized["enabled"] = bool(patch["enabled"])
    if "analysis_mode" in patch:
        mode = str(patch["analysis_mode"] or "")
        if mode not in ANALYSIS_MODES:
            raise ValueError(
                f"analysis_mode must be one of: {', '.join(ANALYSIS_MODES)}"
            )
        normalized["analysis_mode"] = mode
    return normalized


def save_config(
    conn: sqlite3.Connection, patch: dict[str, Any], actor: str
) -> dict[str, Any]:
    """Validate and persist a config patch.

    Any ``api_key`` in the patch is ignored: the key is owned by the
    ``SOC_LLM_API_KEY`` environment variable and the column stays blank.
    Returns the masked stored config.
    """

    normalized = _validate_patch(patch)
    normalized.pop("api_key", None)
    current = get_config(conn)
    merged = {**current, **normalized, "api_key": ""}
    conn.execute(
        "INSERT INTO llm_config (id, base_url, api_key, model, user_agent, "
        "temperature, max_tokens, timeout_seconds, json_mode, analysis_mode, "
        "enabled, updated_at, updated_by) "
        "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET base_url = excluded.base_url, "
        "api_key = excluded.api_key, model = excluded.model, "
        "user_agent = excluded.user_agent, temperature = excluded.temperature, "
        "max_tokens = excluded.max_tokens, "
        "timeout_seconds = excluded.timeout_seconds, "
        "json_mode = excluded.json_mode, analysis_mode = excluded.analysis_mode, "
        "enabled = excluded.enabled, updated_at = excluded.updated_at, "
        "updated_by = excluded.updated_by",
        (
            merged["base_url"],
            merged["api_key"],
            merged["model"],
            merged["user_agent"] or DEFAULT_USER_AGENT,
            merged["temperature"],
            merged["max_tokens"],
            merged["timeout_seconds"],
            1 if merged["json_mode"] else 0,
            merged["analysis_mode"],
            1 if merged["enabled"] else 0,
            now_iso(),
            actor,
        ),
    )
    return masked_config(get_config(conn))


def llm_ready(config: dict[str, Any]) -> bool:
    """True when the stored config can attempt a chat completion."""

    return bool(
        str(config.get("base_url") or "").strip()
        and str(config.get("api_key") or "").strip()
        and str(config.get("model") or "").strip()
    )


def should_use_llm(conn: sqlite3.Connection, analysis_mode: str | None) -> bool:
    """Resolve the effective analysis decision for one investigation run.

    ``analysis_mode`` may be ``None`` (read ``analysis_mode`` from the config),
    ``auto`` (LLM only when configured and enabled), ``llm`` (force, raise
    ``LlmNotConfigured`` later if incomplete) or ``simulated`` (never).
    """

    config = get_config(conn)
    mode = analysis_mode or str(config.get("analysis_mode") or "auto")
    if mode == "simulated":
        return False
    if mode == "llm":
        return True
    return bool(config.get("enabled")) and llm_ready(config)


# ---------------------------------------------------------------------------
# chat completions
# ---------------------------------------------------------------------------


def _completion_url(base_url: str) -> str:
    url = base_url.strip().rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    return f"{url}/chat/completions"


def chat(
    conn: sqlite3.Connection,
    messages: list[dict[str, str]],
    *,
    max_tokens: int | None = None,
) -> dict[str, Any]:
    """Perform one OpenAI-compatible chat completion and return usage details.

    ``max_tokens`` overrides the stored config for one call (used by the repair
    loop when a response was truncated by the configured budget).

    Raises :class:`LlmNotConfigured` when the stored config is incomplete and
    :class:`LlmError` for transport/HTTP/parse failures.
    """

    config = get_config(conn)
    base_url = str(config.get("base_url") or "").strip()
    api_key = str(config.get("api_key") or "").strip()
    model = str(config.get("model") or "").strip()
    if not base_url or not api_key or not model:
        raise LlmNotConfigured("base_url, api_key and model are all required")

    limit = int(config.get("max_tokens", DEFAULT_MAX_TOKENS))
    if max_tokens is not None:
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int):
            raise ValueError("max_tokens override must be an integer")
        if not 1 <= max_tokens <= 65536:
            raise ValueError("max_tokens override must be between 1 and 65536")
        limit = max_tokens
    body: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": float(config.get("temperature", 0.2)),
        "max_tokens": limit,
    }
    if config.get("json_mode"):
        body["response_format"] = {"type": "json_object"}

    request = urllib.request.Request(
        _completion_url(base_url),
        data=canonical_json(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": str(config.get("user_agent") or DEFAULT_USER_AGENT),
        },
        method="POST",
    )
    timeout = max(CHAT_TIMEOUT_FLOOR, min(CHAT_TIMEOUT_CEILING, int(config.get("timeout_seconds", 60))))
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise LlmError(f"HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LlmError(f"transport error: {exc}") from exc
    latency_ms = max(int((time.monotonic() - started) * 1000), 1)
    if status != 200:
        raise LlmError(f"HTTP {status}")
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise LlmError("invalid JSON response") from exc
    if not isinstance(payload, dict):
        raise LlmError("invalid response body")

    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LlmError("response has no choices")
    choice = choices[0]
    if not isinstance(choice, dict):
        raise LlmError("invalid choice entry")
    message = choice.get("message")
    text = ""
    if isinstance(message, dict):
        text = str(message.get("content") or "")
    usage_raw = payload.get("usage")
    usage: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
    return {
        "text": text,
        "model": str(payload.get("model") or model),
        "finish_reason": choice.get("finish_reason"),
        "input_tokens": int(usage.get("prompt_tokens") or 0),
        "output_tokens": int(usage.get("completion_tokens") or 0),
        "latency_ms": latency_ms,
    }


def _extract_json(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("response contains no JSON object")
    return cleaned[start : end + 1]


def analyze_case(
    conn: sqlite3.Connection,
    *,
    system_prompt: str,
    user_prompt: str,
    required_keys: tuple[str, ...] = ("summary",),
) -> dict[str, Any]:
    """Ask the model for a JSON verdict and validate minimal required keys.

    Performs at most one repair round-trip when the output is not valid JSON
    or misses a required key (mirroring the ``soc_agent`` agent repair loop).  A
    response cut off by ``max_tokens`` (``finish_reason="length"``) is retried
    once with a doubled budget and a compactness instruction, because resending
    the same prompt at the same cap would truncate identically.
    """

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    last_error = ""
    truncated = False
    budget_override: int | None = None
    for attempt in range(_MAX_REPAIR_ATTEMPTS):
        result = chat(conn, messages, max_tokens=budget_override)
        try:
            parsed = json.loads(_extract_json(result["text"]))
            if not isinstance(parsed, dict):
                raise ValueError("top-level JSON value is not an object")
            missing = [key for key in required_keys if key not in parsed]
            if missing:
                raise ValueError(f"missing required keys: {', '.join(missing)}")
            return {**result, "analysis": parsed}
        except (ValueError, json.JSONDecodeError) as exc:
            last_error = str(exc)[:1200]
            if attempt == _MAX_REPAIR_ATTEMPTS - 1:
                break
            if result.get("finish_reason") == "length":
                truncated = True
                current = (
                    budget_override
                    if budget_override is not None
                    else int(get_config(conn).get("max_tokens", DEFAULT_MAX_TOKENS))
                )
                budget_override = min(65536, max(current * 2, 512))
                repair = (
                    "上一次输出因长度上限被截断，JSON 不完整：\n"
                    f"{last_error}\n"
                    "请输出更紧凑的合法 JSON：summary 不超过 3 句，claims 不超过 3 条，"
                    "reason 不超过 80 字；只输出一个 JSON 对象，不要解释，不要 Markdown。"
                )
            else:
                repair = (
                    "上一次输出不是合法的 JSON 或缺少必需字段：\n"
                    f"{last_error}\n"
                    "请只输出一个合法的 JSON 对象，不要解释，不要 Markdown。"
                )
            messages = [
                *messages,
                {"role": "assistant", "content": result["text"]},
                {"role": "user", "content": repair},
            ]
    suffix = " (output truncated by max_tokens)" if truncated else ""
    raise LlmError(f"model output failed JSON validation: {last_error}{suffix}")


def test_connection(conn: sqlite3.Connection) -> dict[str, Any]:
    """Send a minimal completion using the stored config; never raises."""

    try:
        result = chat(
            conn,
            [{"role": "user", "content": "Reply with the single word: ok"}],
        )
    except LlmError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "model": result["model"],
        "latency_ms": result["latency_ms"],
        "input_tokens": result["input_tokens"],
        "output_tokens": result["output_tokens"],
    }
