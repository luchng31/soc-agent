"""Contract tests for the FastAPI service surface.

The suite runs with SQLite and every external adapter disabled, so it is
dependency-free apart from FastAPI itself.  In the container image the same
tests exercise the real HTTP layer; on a bare workstation without FastAPI they
are skipped rather than failing the research mirror.
"""

from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from unittest import mock
import uuid
from dataclasses import replace
from pathlib import Path

FASTAPI_AVAILABLE = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)
LANGGRAPH_AVAILABLE = importlib.util.find_spec("langgraph") is not None

try:
    from fake_llm import FakeLlm
except ImportError:  # pragma: no cover - only when agent deps are absent
    FakeLlm = None


def _alert_payload(alert_id: str | None = None) -> dict:
    return {
        "alert_id": alert_id or str(uuid.uuid4()),
        "source": "service-tests",
        "source_type": "edr",
        "rule_id": "test-001",
        "title": "Suspicious PowerShell",
        "description": "Encoded command launched from Office",
        "severity": "high",
        "observed_at": "2026-11-13T08:00:00Z",
        "entities": [{"type": "host", "value": "ws-test-01", "role": "victim"}],
        "raw_ref": "test://alert",
        "dedup_key": f"test:{uuid.uuid4()}",
        "labels": {"origin": "unit-test"},
        "taint": "untrusted",
    }


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class ServiceApiTest(unittest.TestCase):
    def setUp(self) -> None:
        from fastapi.testclient import TestClient

        from soc_agent.config import load_settings
        from soc_agent.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        settings = replace(
            load_settings(),
            db_url="",
            db_path=str(Path(self.tmp.name) / "service.db"),
            auth_mode="static",
            analyst_token="bare-analyst-alpha7",
            approver_token="bare-approver-beta3",
            admin_token="bare-admin-gamma9",
            service_token="bare-service-delta4",
            neo4j_enabled=False,
            redis_enabled=False,
            minio_enabled=False,
            opa_enabled=False,
            auto_investigation=False,
            seed_demo=False,
            cors_origins=(),
            llm_api_key="test-key",
            llm_model="fake-model",
        )
        self.client = TestClient(create_app(settings))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.headers = {"Authorization": "Bearer bare-analyst-alpha7"}

    def _create_case(self) -> dict:
        response = self.client.post(
            "/v1/alerts", json=_alert_payload(), headers=self.headers
        )
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()

    def test_health_and_readiness(self) -> None:
        health = self.client.get("/healthz")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")
        self.assertEqual(health.json()["db_backend"], "sqlite")

        ready = self.client.get("/readyz")
        self.assertEqual(ready.status_code, 200, ready.text)
        self.assertEqual(ready.json()["status"], "ok")
        self.assertEqual(ready.json()["checks"]["neo4j"]["status"], "disabled")

    def test_alert_ingest_is_idempotent_and_triageable(self) -> None:
        payload = _alert_payload()
        first = self.client.post("/v1/alerts", json=payload, headers=self.headers)
        self.assertEqual(first.status_code, 202, first.text)
        first_body = first.json()
        self.assertFalse(first_body["deduplicated"])

        duplicate = self.client.post(
            "/v1/alerts", json=payload, headers=self.headers
        )
        self.assertEqual(duplicate.status_code, 202, duplicate.text)
        self.assertTrue(duplicate.json()["deduplicated"])
        self.assertEqual(duplicate.json()["case_id"], first_body["case_id"])

        case = self.client.get(
            f"/v1/cases/{first_body['case_id']}", headers=self.headers
        )
        self.assertEqual(case.status_code, 200, case.text)
        self.assertEqual(case.json()["status"], "new")

        triage = self.client.post(
            f"/v1/cases/{first_body['case_id']}/triage",
            json={},
            headers=self.headers,
        )
        self.assertEqual(triage.status_code, 202, triage.text)
        self.assertEqual(triage.json()["status"], "triaged")

        conflict = self.client.post(
            f"/v1/cases/{first_body['case_id']}/triage",
            json={},
            headers=self.headers,
        )
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json()["error"]["code"], "CONFLICT")

    def test_audit_report_graph_and_close(self) -> None:
        created = self._create_case()
        case_id = created["case_id"]
        triage = self.client.post(
            f"/v1/cases/{case_id}/triage",
            json={},
            headers=self.headers,
        )
        self.assertEqual(triage.status_code, 202, triage.text)
        version = triage.json()["state_version"]

        audit = self.client.get(
            f"/v1/cases/{case_id}/audit/verify", headers=self.headers
        )
        self.assertEqual(audit.status_code, 200, audit.text)
        self.assertTrue(audit.json()["valid"])

        graph = self.client.get(
            f"/v1/cases/{case_id}/graph", headers=self.headers
        )
        self.assertEqual(graph.status_code, 200, graph.text)
        self.assertTrue(graph.json()["nodes"])
        self.assertTrue(
            any(node["type"] == "case" for node in graph.json()["nodes"])
        )

        report = self.client.get(
            f"/v1/cases/{case_id}/report?format=markdown",
            headers=self.headers,
        )
        self.assertEqual(report.status_code, 200, report.text)
        self.assertIn("Suspicious PowerShell", report.text)

        closed = self.client.post(
            f"/v1/cases/{case_id}/close",
            json={
                "resolution": "true_positive",
                "reason": "confirmed by unit test",
                "expected_state_version": version,
            },
            headers=self.headers,
        )
        self.assertEqual(closed.status_code, 200, closed.text)
        self.assertEqual(closed.json()["status"], "closed")

    def test_auth_and_error_envelope(self) -> None:
        unauthorized = self.client.get("/v1/cases")
        self.assertEqual(unauthorized.status_code, 401)
        self.assertEqual(
            unauthorized.json()["error"]["code"], "UNAUTHORIZED"
        )

        missing = self.client.get(
            f"/v1/cases/{uuid.uuid4()}", headers=self.headers
        )
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.json()["error"]["code"], "NOT_FOUND")

        invalid = self.client.post(
            "/v1/alerts",
            json={"alert_id": "not-a-uuid"},
            headers=self.headers,
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(
            invalid.json()["error"]["code"], "VALIDATION_ERROR"
        )

    def test_approver_cannot_triage(self) -> None:
        created = self._create_case()
        response = self.client.post(
            f"/v1/cases/{created['case_id']}/triage",
            json={},
            headers={"Authorization": "Bearer bare-approver-beta3"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "FORBIDDEN")

    @unittest.skipUnless(
        LANGGRAPH_AVAILABLE and FakeLlm is not None,
        "agent dependencies are not installed",
    )
    def test_agent_triage_runs_in_process(self) -> None:
        assert FakeLlm is not None
        created = self._create_case()
        case_id = created["case_id"]
        self.client.app.state.llm = FakeLlm()

        response = self.client.post(
            f"/v1/cases/{case_id}/agent/triage", headers=self.headers
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertFalse(response.json()["queued"])

        case = self.client.get(f"/v1/cases/{case_id}", headers=self.headers)
        self.assertEqual(case.status_code, 200, case.text)
        self.assertEqual(case.json()["status"], "triaged")

        runs = self.client.get(
            f"/v1/cases/{case_id}/agent/runs", headers=self.headers
        )
        self.assertEqual(runs.status_code, 200, runs.text)
        items = runs.json()["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["status"], "completed")
        self.assertEqual(items[0]["output"]["severity"], "high")

        audit = self.client.get(
            f"/v1/cases/{case_id}/audit", headers=self.headers
        )
        self.assertEqual(audit.status_code, 200, audit.text)
        self.assertTrue(
            any(
                item["event_type"] == "agent.step"
                for item in audit.json()["items"]
            )
        )
        verify = self.client.get(
            f"/v1/cases/{case_id}/audit/verify", headers=self.headers
        )
        self.assertTrue(verify.json()["valid"])

    def test_agent_run_accepts_and_records_failure(self) -> None:
        assert FakeLlm is not None
        created = self._create_case()
        case_id = created["case_id"]
        self.client.app.state.llm = FakeLlm()

        response = self.client.post(
            f"/v1/cases/{case_id}/agent/run", headers=self.headers
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertFalse(response.json()["queued"])
        self.assertEqual(response.json()["node"], "case")

        runs = self.client.get(
            f"/v1/cases/{case_id}/agent/runs", headers=self.headers
        )
        self.assertEqual(runs.status_code, 200, runs.text)
        items = runs.json()["items"]
        nodes = [item["node"] for item in items]
        self.assertIn("triage", nodes)
        self.assertIn("planner", nodes)
        planner = next(item for item in items if item["node"] == "planner")
        self.assertEqual(planner["status"], "failed")

        case = self.client.get(f"/v1/cases/{case_id}", headers=self.headers)
        self.assertEqual(case.json()["status"], "needs_human")

        again = self.client.post(
            f"/v1/cases/{case_id}/agent/run", headers=self.headers
        )
        self.assertEqual(again.status_code, 409)

    def test_agent_triage_conflicts_after_manual_triage(self) -> None:
        created = self._create_case()
        case_id = created["case_id"]
        manual = self.client.post(
            f"/v1/cases/{case_id}/triage",
            json={},
            headers=self.headers,
        )
        self.assertEqual(manual.status_code, 202, manual.text)

        response = self.client.post(
            f"/v1/cases/{case_id}/agent/triage", headers=self.headers
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "CONFLICT")

    def test_agent_triage_forbidden_for_approver(self) -> None:
        created = self._create_case()
        response = self.client.post(
            f"/v1/cases/{created['case_id']}/agent/triage",
            headers={"Authorization": "Bearer bare-approver-beta3"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "FORBIDDEN")

    def test_openapi_contract_is_available(self) -> None:
        response = self.client.get("/openapi.json")
        self.assertEqual(response.status_code, 200)
        paths = response.json()["paths"]
        self.assertIn("/v1/alerts", paths)
        self.assertIn("/v1/cases/{case_id}/actions", paths)
        self.assertIn("/v1/cases/{case_id}/agent/run", paths)
        self.assertIn("/v1/admin/graph/rebuild", paths)
        self.assertIn("/v1/playbooks", paths)
        self.assertIn("/v1/llm/config", paths)

    def test_playbooks_library_and_match(self) -> None:
        library = self.client.get("/v1/playbooks", headers=self.headers)
        self.assertEqual(library.status_code, 200, library.text)
        payload = library.json()
        self.assertEqual(payload["directory"], "playbooks")
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["errors"], [])

        matched = self.client.get(
            "/v1/playbooks/match?rule_id=942100", headers=self.headers
        )
        self.assertEqual(matched.status_code, 200, matched.text)
        self.assertEqual(
            [item["id"] for item in matched.json()["matched"]],
            ["sql_injection"],
        )
        self.assertEqual(matched.json()["policy"]["actions"], ["block_ip"])

        invalid = self.client.get("/v1/playbooks/match", headers=self.headers)
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.json()["error"]["code"], "VALIDATION_ERROR")

    def test_llm_config_masking_and_validation(self) -> None:
        with mock.patch.dict(os.environ, {"SOC_LLM_API_KEY": ""}):
            response = self.client.get("/v1/llm/config", headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["api_key_set"])

        with mock.patch.dict(
            os.environ, {"SOC_LLM_API_KEY": "sk-secret-9ab2"}
        ):
            saved = self.client.post(
                "/v1/llm/config",
                json={
                    "base_url": "https://llm.test/v1",
                    "api_key": "sk-secret-9ab2",
                    "model": "test-model",
                    "enabled": True,
                },
                headers=self.headers,
            )
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertEqual(saved.json()["api_key"], "***9ab2")
            self.assertTrue(saved.json()["api_key_set"])

            fetched = self.client.get("/v1/llm/config", headers=self.headers)
            self.assertEqual(fetched.json()["api_key"], "***9ab2")

        invalid = self.client.post(
            "/v1/llm/config", json={"temperature": 9}, headers=self.headers
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.json()["error"]["code"], "VALIDATION_ERROR")

        invalid = self.client.post(
            "/v1/llm/config", json={"unknown_field": 1}, headers=self.headers
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertIn("unknown fields", invalid.json()["error"]["message"])

        forbidden = self.client.post(
            "/v1/llm/config",
            json={"model": "x"},
            headers={"Authorization": "Bearer bare-approver-beta3"},
        )
        self.assertEqual(forbidden.status_code, 403)

    def test_llm_test_reports_unconfigured(self) -> None:
        response = self.client.post("/v1/llm/test", headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["ok"])
        self.assertIn("required", response.json()["error"])


if __name__ == "__main__":
    unittest.main()
