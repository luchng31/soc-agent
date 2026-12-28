"""LLM configuration API and LLM-analysis integration tests."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from soc_agent.domain import llm_config as llm
from soc_agent.domain import api_views
from soc_agent import core
from http_harness import ANALYST_TOKEN, APPROVER_TOKEN, FastApiTestServer
from soc_agent.domain.loghub_investigator import run_investigation
from soc_agent.scenario_runner import run_scenario

BASE_DIR = Path(__file__).resolve().parents[1]
EXCYTIN_SCENARIO = BASE_DIR / "scenarios" / "excytin_38" / "scenario.json"


def _completion_response(text: str, *, model: str = "test-model") -> dict:
    return {
        "model": model,
        "choices": [
            {
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": text},
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self.status = 200
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class LlmConfigApiTest(unittest.TestCase):
    def setUp(self) -> None:
        env_patch = mock.patch.dict(
            os.environ, {"SOC_LLM_API_KEY": "sk-secret-9ab2"}
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self.scenario = run_scenario(self.db_path, EXCYTIN_SCENARIO)
        self.assertTrue(self.scenario["passed"])
        self.server = FastApiTestServer(self.db_path)
        self.server.__enter__()
        self.base = self.server.base

    def tearDown(self) -> None:
        self.server.__exit__(None, None, None)
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        token: str | None = None,
    ) -> tuple[int, dict]:
        data = None
        headers = {}
        bearer = ANALYST_TOKEN if token is None else token
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_default_config_is_reported_masked(self) -> None:
        with mock.patch.dict(os.environ, {"SOC_LLM_API_KEY": ""}):
            status, payload = self._request("GET", "/v1/llm/config")
        self.assertEqual(status, 200)
        self.assertFalse(payload["api_key_set"])
        self.assertEqual(payload["api_key"], "")
        self.assertEqual(payload["analysis_mode"], "auto")
        self.assertEqual(payload["max_tokens"], 2048)
        self.assertFalse(payload["enabled"])

    def test_save_config_roundtrip_and_masking(self) -> None:
        status, saved = self._request(
            "POST",
            "/v1/llm/config",
            {
                "base_url": "https://llm.test/v1",
                "api_key": "sk-secret-9ab2",
                "model": "test-model",
                "user_agent": "soc-agent-lab/1.0",
                "enabled": True,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(saved["api_key_set"])
        self.assertEqual(saved["api_key"], "***9ab2")
        self.assertEqual(saved["base_url"], "https://llm.test/v1")
        self.assertTrue(saved["enabled"])

        status, fetched = self._request("GET", "/v1/llm/config")
        self.assertEqual(status, 200)
        self.assertEqual(fetched["api_key"], "***9ab2")
        self.assertEqual(fetched["user_agent"], "soc-agent-lab/1.0")

        conn = core.connect()
        try:
            row = conn.execute(
                "SELECT api_key FROM llm_config WHERE id = 1"
            ).fetchone()
            self.assertEqual(row["api_key"], "")
        finally:
            conn.close()

    def test_api_key_patch_is_ignored_in_favour_of_environment(self) -> None:
        status, saved = self._request(
            "POST",
            "/v1/llm/config",
            {
                "base_url": "https://llm.test/v1",
                "api_key": "sk-first-abcd",
                "model": "m1",
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(saved["api_key_set"])
        self.assertEqual(saved["api_key"], "***9ab2")

    def test_api_key_patch_cannot_clear_environment_key(self) -> None:
        status, saved = self._request(
            "POST", "/v1/llm/config", {"api_key": "-"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(saved["api_key_set"])
        self.assertEqual(saved["api_key"], "***9ab2")

    def test_save_config_validation_errors(self) -> None:
        status, payload = self._request(
            "POST", "/v1/llm/config", {"temperature": 9}
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")

        status, payload = self._request(
            "POST", "/v1/llm/config", {"analysis_mode": "bogus"}
        )
        self.assertEqual(status, 400)

        status, payload = self._request(
            "POST", "/v1/llm/config", {"unknown_field": 1}
        )
        self.assertEqual(status, 400)
        self.assertIn("unknown fields", payload["error"]["message"])

        status, payload = self._request(
            "POST", "/v1/llm/config", {"base_url": "ftp://nope"}
        )
        self.assertEqual(status, 400)

    def test_approver_cannot_modify_config(self) -> None:
        status, _ = self._request(
            "POST",
            "/v1/llm/config",
            {"base_url": "https://llm.test/v1"},
            token=APPROVER_TOKEN,
        )
        self.assertEqual(status, 403)

    def test_llm_test_reports_unconfigured_failure(self) -> None:
        status, payload = self._request("POST", "/v1/llm/test", {})
        self.assertEqual(status, 200)
        self.assertFalse(payload["ok"])
        self.assertIn("required", payload["error"])

    def test_llm_test_uses_chat_transport(self) -> None:
        with mock.patch.object(
            llm,
            "chat",
            return_value={
                "text": "ok",
                "model": "test-model",
                "latency_ms": 12,
                "input_tokens": 1,
                "output_tokens": 1,
            },
        ):
            status, payload = self._request("POST", "/v1/llm/test", {})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["model"], "test-model")

    def test_chat_posts_openai_compatible_request(self) -> None:
        self._request(
            "POST",
            "/v1/llm/config",
            {
                "base_url": "https://llm.test/v1",
                "api_key": "sk-xyz",
                "model": "test-model",
                "user_agent": "ua-check/1",
            },
        )
        captured: dict = {}

        def fake_urlopen(request, timeout=None):  # type: ignore[no-untyped-def]
            captured["url"] = request.full_url
            captured["headers"] = dict(request.header_items())
            captured["body"] = json.loads(request.data.decode("utf-8"))
            captured["timeout"] = timeout
            return _FakeResponse(
                _completion_response('{"summary": "ok", "severity": "low"}')
            )

        with mock.patch.dict(os.environ, {"SOC_LLM_API_KEY": "sk-xyz"}):
            with mock.patch.object(llm.urllib.request, "urlopen", fake_urlopen):
                result = llm.chat(core.connect(), [{"role": "user", "content": "hi"}])

        self.assertEqual(captured["url"], "https://llm.test/v1/chat/completions")
        self.assertEqual(captured["body"]["model"], "test-model")
        self.assertEqual(captured["body"]["max_tokens"], 2048)
        headers = {key.lower(): value for key, value in captured["headers"].items()}
        self.assertEqual(headers["authorization"], "Bearer sk-xyz")
        self.assertEqual(headers["user-agent"], "ua-check/1")
        self.assertEqual(result["model"], "test-model")
        self.assertEqual(result["input_tokens"], 10)


class LlmAnalysisTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self.scenario = run_scenario(self.db_path, EXCYTIN_SCENARIO)
        self.case_id = self.scenario["case_id"]
        self._saved_env = {
            key: os.environ.get(key)
            for key in (
                "SOC_LOGHUB_URL",
                "SOC_INVESTIGATION_SOURCES",
                "SOC_LLM_API_KEY",
            )
        }
        os.environ["SOC_LLM_API_KEY"] = "sk-test"
        os.environ["SOC_LOGHUB_URL"] = "http://loghub.test"
        os.environ["SOC_INVESTIGATION_SOURCES"] = "ndr"
        conn = core.connect()
        try:
            self.alert_row = conn.execute(
                "SELECT * FROM alerts WHERE case_id = ? ORDER BY observed_at LIMIT 1",
                (self.case_id,),
            ).fetchone()
            self.assertIsNotNone(self.alert_row)
            alert_payload = json.loads(self.alert_row["payload"])
            self.alert_entity_values = [
                str(entity["value"])
                for entity in (alert_payload.get("entities") or [])
                if entity.get("value")
            ]
        finally:
            conn.close()

    def tearDown(self) -> None:
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def _fake_hit(self) -> dict:
        return {
            "source_type": "ndr",
            "observed_at": self.alert_row["observed_at"],
            "raw_ref": f"test://{self.alert_row['id']}",
            "event": {
                "src_ip": self.alert_entity_values[0] if self.alert_entity_values else "10.0.0.9"
            },
        }

    def _analysis_json(self) -> str:
        return json.dumps(
            {
                "summary": "模型认为这是一次真实的横向移动尝试。",
                "claims": [{"text": "源主机在窗口内发起多次异常连接。"}],
                "severity": "high",
                "recommendation": {"action": "isolate_host", "target": "WS07", "reason": "证据充分"},
            }
        )

    def _configure_llm(self, conn) -> None:  # type: ignore[no-untyped-def]
        llm.save_config(
            conn,
            {
                "base_url": "https://llm.test/v1",
                "api_key": "sk-test",
                "model": "test-model",
                "enabled": True,
                "analysis_mode": "auto",
            },
            "test",
        )

    def test_llm_analysis_writes_hypothesis_claim_and_audit(self) -> None:
        conn = core.connect()
        self._configure_llm(conn)
        conn.close()

        def fake_chat(conn_ref, messages, max_tokens=None):  # type: ignore[no-untyped-def]
            return {
                "text": self._analysis_json(),
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 100,
                "output_tokens": 30,
                "latency_ms": 250,
            }

        with mock.patch.object(
            core,
            "connect",
            side_effect=lambda *a, **kw: core.db_backend.connect(self.db_path),
        ):
            with mock.patch(
                "soc_agent.domain.loghub_investigator._collect_hits",
                return_value=([self._fake_hit()], 1, {"ndr": {"ok": True, "hits": 1}}),
            ):
                with mock.patch.object(llm, "chat", fake_chat):
                    summary = run_investigation(
                        core.connect(),
                        self.case_id,
                        "trace-llm-1",
                        "service:investigator",
                    )

        self.assertTrue(summary["llm_analysis"]["used"])
        self.assertEqual(summary["llm_analysis"]["analysis_mode"], "auto")

        conn = core.connect()
        try:
            claim = conn.execute(
                "SELECT * FROM claims WHERE created_by = 'agent:llm-investigator' "
                "AND case_id = ?",
                (self.case_id,),
            ).fetchone()
            self.assertIsNotNone(claim)
            self.assertEqual(claim["claim_type"], "hypothesis")
            self.assertIn("模型认为", claim["text"])

            audit_rows = conn.execute(
                "SELECT payload FROM audit_events WHERE case_id = ? AND event_type = "
                "'investigate.llm_analysis' ORDER BY event_seq DESC LIMIT 1",
                (self.case_id,),
            ).fetchall()
            self.assertEqual(len(audit_rows), 1)
            payload = json.loads(audit_rows[0]["payload"])
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["model"], "test-model")
            self.assertEqual(payload["input_tokens"], 100)
            self.assertEqual(payload["severity"], "high")
        finally:
            conn.close()

    def test_llm_failure_degrades_and_records_audit(self) -> None:
        conn = core.connect()
        self._configure_llm(conn)
        conn.close()

        with mock.patch.object(
            core,
            "connect",
            side_effect=lambda *a, **kw: core.db_backend.connect(self.db_path),
        ):
            with mock.patch(
                "soc_agent.domain.loghub_investigator._collect_hits",
                return_value=([self._fake_hit()], 1, {"ndr": {"ok": True, "hits": 1}}),
            ):
                with mock.patch.object(
                    llm, "chat", side_effect=llm.LlmError("HTTP 503: overloaded")
                ):
                    summary = run_investigation(
                        core.connect(),
                        self.case_id,
                        "trace-llm-2",
                        "service:investigator",
                    )

        self.assertFalse(summary["llm_analysis"]["used"])
        self.assertIn("HTTP 503", summary["llm_analysis"]["error"])

        conn = core.connect()
        try:
            claim = conn.execute(
                "SELECT 1 FROM claims WHERE created_by = 'agent:llm-investigator' "
                "AND case_id = ?",
                (self.case_id,),
            ).fetchone()
            self.assertIsNone(claim)
            row = conn.execute(
                "SELECT payload FROM audit_events WHERE case_id = ? AND event_type = "
                "'investigate.llm_analysis' ORDER BY event_seq DESC LIMIT 1",
                (self.case_id,),
            ).fetchone()
            self.assertIsNotNone(row)
            payload = json.loads(row["payload"])
            self.assertFalse(payload["ok"])
            self.assertIn("HTTP 503", payload["error"])
        finally:
            conn.close()

    def test_simulated_mode_never_calls_model(self) -> None:
        conn = core.connect()
        self._configure_llm(conn)
        conn.close()

        with mock.patch.object(
            core,
            "connect",
            side_effect=lambda *a, **kw: core.db_backend.connect(self.db_path),
        ):
            with mock.patch(
                "soc_agent.domain.loghub_investigator._collect_hits",
                return_value=([self._fake_hit()], 1, {"ndr": {"ok": True, "hits": 1}}),
            ):
                with mock.patch.object(llm, "chat") as chat_mock:
                    summary = run_investigation(
                        core.connect(),
                        self.case_id,
                        "trace-llm-3",
                        "service:investigator",
                        analysis_mode="simulated",
                    )

        self.assertFalse(summary["llm_analysis"]["used"])
        chat_mock.assert_not_called()

    def test_disabled_config_skips_model_in_auto_mode(self) -> None:
        conn = core.connect()
        llm.save_config(
            conn,
            {
                "base_url": "https://llm.test/v1",
                "api_key": "sk-test",
                "model": "test-model",
                "enabled": False,
            },
            "test",
        )
        conn.close()

        with mock.patch.object(
            core,
            "connect",
            side_effect=lambda *a, **kw: core.db_backend.connect(self.db_path),
        ):
            with mock.patch(
                "soc_agent.domain.loghub_investigator._collect_hits",
                return_value=([self._fake_hit()], 1, {"ndr": {"ok": True, "hits": 1}}),
            ):
                with mock.patch.object(llm, "chat") as chat_mock:
                    summary = run_investigation(
                        core.connect(),
                        self.case_id,
                        "trace-llm-4",
                        "service:investigator",
                    )

        self.assertFalse(summary["llm_analysis"]["used"])
        chat_mock.assert_not_called()

    def test_truncated_output_retries_with_larger_budget(self) -> None:
        conn = core.connect()
        self._configure_llm(conn)
        llm.save_config(conn, {"max_tokens": 64}, "test")
        budgets: list[int | None] = []

        def fake_chat(conn_ref, messages, max_tokens=None):  # type: ignore[no-untyped-def]
            budgets.append(max_tokens)
            if len(budgets) == 1:
                return {
                    "text": '{"summary": "被截断',
                    "model": "test-model",
                    "finish_reason": "length",
                    "input_tokens": 10,
                    "output_tokens": 64,
                    "latency_ms": 5,
                }
            return {
                "text": self._analysis_json(),
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 10,
                "output_tokens": 20,
                "latency_ms": 5,
            }

        try:
            with mock.patch.object(llm, "chat", side_effect=fake_chat):
                result = llm.analyze_case(
                    conn, system_prompt="system", user_prompt="user"
                )
        finally:
            conn.close()
        self.assertIn("analysis", result)
        self.assertEqual(budgets[0], None)
        self.assertEqual(budgets[1], 512)

    def test_case_detail_exposes_llm_analysis(self) -> None:
        conn = core.connect()
        self._configure_llm(conn)
        conn.close()

        def fake_chat(conn_ref, messages, max_tokens=None):  # type: ignore[no-untyped-def]
            return {
                "text": self._analysis_json(),
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 100,
                "output_tokens": 30,
                "latency_ms": 250,
            }

        with mock.patch.object(
            core,
            "connect",
            side_effect=lambda *a, **kw: core.db_backend.connect(self.db_path),
        ):
            with mock.patch(
                "soc_agent.domain.loghub_investigator._collect_hits",
                return_value=([self._fake_hit()], 1, {"ndr": {"ok": True, "hits": 1}}),
            ):
                with mock.patch.object(llm, "chat", fake_chat):
                    run_investigation(
                        core.connect(),
                        self.case_id,
                        "trace-llm-5",
                        "service:investigator",
                    )

        conn = core.connect()
        try:
            row = conn.execute(
                "SELECT * FROM cases WHERE id = ?", (self.case_id,)
            ).fetchone()
            detail = api_views.case_detail(conn, row)
        finally:
            conn.close()
        analysis = detail["llm_analysis"]
        self.assertIsNotNone(analysis)
        self.assertTrue(analysis["used"])
        self.assertEqual(analysis["severity"], "high")
        self.assertEqual(analysis["summary"], "模型认为这是一次真实的横向移动尝试。")
        self.assertEqual(
            analysis["recommendation"]["target"], {"type": "other", "value": "WS07"}
        )
