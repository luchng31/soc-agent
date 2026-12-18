"""LLM triage: model-backed judgment with deterministic transition and audit."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from app_bare import llm
from app_bare import server as core
from app_bare.app import LocalHandler
from app_bare.auth import ANALYST_TOKEN


def _triage_json() -> str:
    return json.dumps(
        {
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
            "recommended_tools": ["read_alert", "run_investigation"],
            "rationale": "告警显示 UNION SELECT 注入特征，需优先核实。",
        }
    )


class TriageApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self._saved_env = {
            key: os.environ.get(key)
            for key in (
                "SOC_LOGHUB_URL",
                "SOC_INVESTIGATION_AUTO",
                "SOC_INVESTIGATION_SOURCES",
            )
        }
        os.environ.pop("SOC_LOGHUB_URL", None)
        os.environ.pop("SOC_INVESTIGATION_AUTO", None)
        os.environ["SOC_INVESTIGATION_SOURCES"] = "waf,ndr"
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.httpd.server_address[:2]
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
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

    def _configure_llm(self, enabled: bool = True, analysis_mode: str = "auto") -> None:
        conn = core.connect()
        try:
            llm.save_config(
                conn,
                {
                    "base_url": "https://llm.test/v1",
                    "api_key": "sk-test",
                    "model": "test-model",
                    "enabled": enabled,
                    "analysis_mode": analysis_mode,
                    "max_tokens": 2048,
                },
                "test",
            )
        finally:
            conn.close()

    def test_triage_updates_severity_and_exposes_assessment(self) -> None:
        self._configure_llm()
        case_id = self._ingest(severity="low")

        def fake_chat(conn_ref, messages, max_tokens=None):  # type: ignore[no-untyped-def]
            return {
                "text": _triage_json(),
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 120,
                "output_tokens": 40,
                "latency_ms": 300,
            }

        with mock.patch.object(llm, "chat", side_effect=fake_chat):
            status, payload = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202, payload)
        self.assertEqual(payload["status"], "investigating")
        self.assertEqual(payload["severity"], "critical")
        self.assertTrue(payload["triage"]["used"])
        self.assertEqual(payload["triage"]["priority"], "P0")
        self.assertEqual(payload["triage"]["hypotheses"][0]["claim_type"], "inference")
        self.assertIn("UNION SELECT", payload["triage"]["rationale"])

        status, detail = self._request("GET", f"/v1/cases/{case_id}")
        self.assertEqual(status, 200)
        self.assertEqual(detail["triage"]["priority"], "P0")
        self.assertEqual(detail["triage"]["model"], "test-model")

        status, audit = self._request("GET", f"/v1/cases/{case_id}/audit")
        self.assertEqual(status, 200)
        types = [item["event_type"] for item in audit["items"]]
        self.assertIn("triage.llm_analysis", types)
        self.assertIn("triage.finished", types)
        self.assertIn("case.severity_changed", types)

    def test_triage_degrades_when_model_fails(self) -> None:
        self._configure_llm()
        case_id = self._ingest(severity="high")

        with mock.patch.object(llm, "chat", side_effect=llm.LlmError("HTTP 503: overloaded")):
            status, payload = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202, payload)
        self.assertEqual(payload["status"], "investigating")
        self.assertEqual(payload["severity"], "high")
        self.assertFalse(payload["triage"]["used"])
        self.assertIn("HTTP 503", payload["triage"]["error"])

    def test_triage_simulated_mode_skips_model(self) -> None:
        self._configure_llm(analysis_mode="simulated")
        case_id = self._ingest()

        with mock.patch.object(llm, "chat") as chat_mock:
            status, payload = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202, payload)
        self.assertEqual(payload["status"], "investigating")
        self.assertFalse(payload["triage"]["used"])
        chat_mock.assert_not_called()

    def test_triage_twice_conflicts(self) -> None:
        self._configure_llm(enabled=False)
        case_id = self._ingest()
        status, _ = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202)
        status, payload = self._request("POST", f"/v1/cases/{case_id}/triage", {})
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
