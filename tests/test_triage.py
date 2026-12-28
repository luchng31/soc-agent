"""Triage contract on the FastAPI stack.

Manual triage (``POST /v1/cases/{id}/triage``) is deterministic: it flips
``new -> triaged`` without touching severity or calling a model.  Model-backed
judgment lives on the agent endpoint (``POST .../agent/triage``), which only
validates and enqueues; the triage graph runs in a background task and its
outcome is observable through the case, ``/agent/runs`` and the audit chain.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest import mock

from fake_llm import FakeLlm
from soc_agent import core
from soc_agent.agent.llm import LlmError
from soc_agent.domain import llm_config as llm
from http_harness import ANALYST_TOKEN, FastApiTestServer

AGENT_OUTPUT = {
    "severity": "critical",
    "priority": "P0",
    "entities": [
        {"type": "ip", "value": "10.0.0.9", "role": "source"},
    ],
    "initial_hypotheses": [
        {
            "claim_type": "inference",
            "text": "攻击者可能正在尝试 SQL 注入并读取敏感表。",
            "entity_refs": [{"type": "ip", "value": "10.0.0.9"}],
        }
    ],
    "recommended_tools": ["read_alert"],
    "rationale": "告警显示 UNION SELECT 注入特征，需优先核实。",
}

ENV_KEYS = ("SOC_LLM_API_KEY", "SOC_LOGHUB_URL", "SOC_INVESTIGATION_AUTO")


class TriageApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self._saved_env = {key: os.environ.get(key) for key in ENV_KEYS}
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        self.server = FastApiTestServer(self.db_path)
        self.server.__enter__()
        self.base = self.server.base

    def tearDown(self) -> None:
        self.server.__exit__(None, None, None)
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def _request(
        self, method: str, path: str, body: dict | None = None
    ) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {ANALYST_TOKEN}",
            "Content-Type": "application/json",
        }
        request = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def _ingest(self, severity: str = "low") -> str:
        alert_id = str(uuid.uuid4())
        status, payload = self._request(
            "POST",
            "/v1/alerts",
            {
                "alert_id": alert_id,
                "source": "wazuh-lab",
                "source_type": "waf",
                "rule_id": "942100",
                "title": "SQL injection attempt (union select)",
                "description": "GET /index.php?search=1' UNION SELECT user,password",
                "severity": severity,
                "observed_at": "2026-12-10T08:00:00.000Z",
                "raw_ref": f"waf-{alert_id}",
                "dedup_key": f"triage-{alert_id}",
                "entities": [{"type": "ip", "value": "10.0.0.9", "role": "source"}],
                "taint": "untrusted",
            },
        )
        self.assertEqual(status, 202, payload)
        return str(payload["case_id"])

    def _configure_llm(self, enabled: bool = True) -> None:
        conn = core.connect()
        try:
            llm.save_config(
                conn,
                {
                    "base_url": "https://llm.test/v1",
                    "api_key": "sk-test",
                    "model": "test-model",
                    "enabled": enabled,
                    "analysis_mode": "auto",
                    "max_tokens": 2048,
                },
                "test",
            )
            conn.commit()
        finally:
            conn.close()

    def _wait_for(self, probe, timeout: float = 15.0):  # type: ignore[no-untyped-def]
        deadline = time.monotonic() + timeout
        result = None
        while time.monotonic() < deadline:
            result = probe()
            if result:
                return result
            time.sleep(0.05)
        return result

    def _case(self, case_id: str) -> dict:
        status, payload = self._request("GET", f"/v1/cases/{case_id}")
        self.assertEqual(status, 200, payload)
        return payload

    def _runs(self, case_id: str) -> list[dict]:
        status, payload = self._request("GET", f"/v1/cases/{case_id}/agent/runs")
        self.assertEqual(status, 200, payload)
        return list(payload["items"])

    def _audit_types(self, case_id: str) -> list[str]:
        status, payload = self._request("GET", f"/v1/cases/{case_id}/audit")
        self.assertEqual(status, 200, payload)
        return [item["event_type"] for item in payload["items"]]

    def test_manual_triage_is_deterministic_and_skips_model(self) -> None:
        self._configure_llm()
        fake = FakeLlm([AGENT_OUTPUT])
        assert self.server.app is not None
        self.server.app.state.llm = fake
        case_id = self._ingest(severity="low")

        status, payload = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202, payload)
        self.assertEqual(payload["status"], "triaged")
        self.assertEqual(payload["severity"], "low")
        self.assertEqual(fake.calls, [])

        detail = self._case(case_id)
        self.assertEqual(detail["status"], "triaged")
        self.assertEqual(detail["severity"], "low")
        self.assertEqual(self._runs(case_id), [])
        self.assertIn("case.status_changed", self._audit_types(case_id))

    def test_agent_triage_updates_severity_and_records_run(self) -> None:
        self._configure_llm()
        fake = FakeLlm([AGENT_OUTPUT])
        assert self.server.app is not None
        self.server.app.state.llm = fake
        case_id = self._ingest(severity="low")

        with mock.patch.dict(os.environ, {"SOC_LLM_API_KEY": "sk-test"}):
            status, payload = self._request(
                "POST", f"/v1/cases/{case_id}/agent/triage", {}
            )
        self.assertEqual(status, 202, payload)
        self.assertEqual(payload["node"], "triage")
        self.assertFalse(payload["queued"])

        def _done() -> dict | None:
            case = self._case(case_id)
            return case if case["status"] == "triaged" else None

        case = self._wait_for(_done)
        self.assertIsNotNone(case)
        assert case is not None
        self.assertEqual(case["severity"], "critical")
        self.assertEqual(len(fake.calls), 1)

        runs = self._runs(case_id)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "completed")
        self.assertEqual(runs[0]["output"]["severity"], "critical")
        self.assertEqual(runs[0]["output"]["priority"], "P0")
        self.assertEqual(
            runs[0]["output"]["initial_hypotheses"][0]["claim_type"], "inference"
        )
        self.assertIn("UNION SELECT", runs[0]["output"]["rationale"])

        audit_types = self._audit_types(case_id)
        self.assertIn("agent.step", audit_types)
        self.assertIn("case.status_changed", audit_types)

    def test_agent_triage_failure_records_failed_run_and_keeps_new(self) -> None:
        self._configure_llm()
        fake = FakeLlm([LlmError("HTTP 503: overloaded")])
        assert self.server.app is not None
        self.server.app.state.llm = fake
        case_id = self._ingest(severity="high")

        with mock.patch.dict(os.environ, {"SOC_LLM_API_KEY": "sk-test"}):
            status, payload = self._request(
                "POST", f"/v1/cases/{case_id}/agent/triage", {}
            )
        self.assertEqual(status, 202, payload)

        def _failed() -> list[dict] | None:
            runs = [run for run in self._runs(case_id) if run["status"] == "failed"]
            return runs or None

        runs = self._wait_for(_failed)
        self.assertIsNotNone(runs)
        assert runs is not None
        self.assertIn("HTTP 503", runs[0]["error"] or "")

        case = self._case(case_id)
        self.assertEqual(case["status"], "new")
        self.assertEqual(case["severity"], "high")

    def test_agent_triage_without_llm_returns_503(self) -> None:
        case_id = self._ingest()
        status, payload = self._request(
            "POST", f"/v1/cases/{case_id}/agent/triage", {}
        )
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"], "LLM_NOT_CONFIGURED")

    def test_manual_triage_twice_conflicts(self) -> None:
        case_id = self._ingest()
        status, _ = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202)
        status, payload = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"]["code"], "CONFLICT")

    def test_agent_triage_after_manual_triage_conflicts(self) -> None:
        self._configure_llm()
        case_id = self._ingest()
        status, _ = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202)
        status, payload = self._request(
            "POST", f"/v1/cases/{case_id}/agent/triage", {}
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"]["code"], "CONFLICT")

    def test_triage_rejects_invalid_priority(self) -> None:
        case_id = self._ingest()
        status, payload = self._request(
            "POST", f"/v1/cases/{case_id}/triage", {"priority": "highest"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")


if __name__ == "__main__":
    unittest.main()
