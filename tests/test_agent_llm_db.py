"""Tests for build_llm's database llm_config fallback."""

from __future__ import annotations

import importlib.util
import os
import sqlite3
import tempfile
import unittest
from unittest import mock
from dataclasses import replace
from pathlib import Path

AGENT_AVAILABLE = importlib.util.find_spec("pydantic") is not None

if AGENT_AVAILABLE:
    from soc_agent.domain import llm_config as bare_llm
    from soc_agent import core
    from soc_agent.agent.llm import build_llm, llm_configured
    from soc_agent.config import load_settings


@unittest.skipUnless(AGENT_AVAILABLE, "pydantic is required for agent tests")
class BuildLlmDbConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        env_patch = mock.patch.dict(
            os.environ, {"SOC_LLM_API_KEY": "test-key"}
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "agent-llm.db"
        core.init_full_db(self.db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.settings = replace(load_settings(), llm_api_key="")

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def _save_config(self, **overrides: object) -> None:
        patch: dict[str, object] = {
            "base_url": "https://example.invalid/v1",
            "api_key": "test-key",
            "model": "test-model",
            "enabled": True,
            "max_tokens": 100,
        }
        patch.update(overrides)
        bare_llm.save_config(self.conn, patch, "test")  # type: ignore[arg-type]
        self.conn.commit()

    def test_env_key_wins_over_db(self) -> None:
        self._save_config()
        settings = replace(self.settings, llm_api_key="env-key")
        client = build_llm(settings, self.conn)
        self.assertEqual(client.settings.llm_api_key, "env-key")
        self.assertIsNone(client._chat)

    def test_db_fallback_builds_bare_backed_client(self) -> None:
        self._save_config()
        self.assertTrue(llm_configured(self.settings, self.conn))
        client = build_llm(self.settings, self.conn)
        self.assertEqual(client.settings.llm_model, "test-model")
        self.assertEqual(client.settings.llm_base_url, "https://example.invalid/v1")
        self.assertEqual(client.settings.llm_max_tokens, 8192)
        self.assertIsNotNone(client._chat)

        seen: dict[str, object] = {}

        def fake_chat(conn, messages, *, max_tokens=None):  # noqa: ANN001 - test double
            seen["max_tokens"] = max_tokens
            return {
                "text": '{"ok": true}',
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 11,
                "output_tokens": 7,
                "latency_ms": 3,
            }

        original = bare_llm.chat
        bare_llm.chat = fake_chat  # type: ignore[misc]
        try:
            text, raw = client._chat([{"role": "user", "content": "hi"}], True)  # type: ignore[misc]
        finally:
            bare_llm.chat = original
        self.assertEqual(text, '{"ok": true}')
        self.assertEqual(raw["input_tokens"], 11)
        self.assertEqual(seen["max_tokens"], 8192)

    def test_db_disabled_config_is_ignored(self) -> None:
        self._save_config(enabled=False)
        self.assertFalse(llm_configured(self.settings, self.conn))
        client = build_llm(self.settings, self.conn)
        self.assertEqual(client.settings.llm_api_key, "")
        self.assertIsNone(client._chat)

    def test_no_conn_keeps_env_settings(self) -> None:
        client = build_llm(self.settings)
        self.assertEqual(client.settings.llm_api_key, "")
        self.assertIsNone(client._chat)
