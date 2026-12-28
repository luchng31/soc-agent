"""HTTP tests for the local soc-agent application."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from soc_agent import core
from soc_agent.execution.base import ActuationRequest, ActuationResult
from http_harness import ANALYST_TOKEN, APPROVER_TOKEN, FastApiTestServer
from soc_agent.scenario_runner import run_scenario


class _FakeGatewayActuator:
    name = "fake-gateway"
    mode = "gateway"

    def supports(self, action_type: str) -> bool:
        return True

    def apply(self, request: ActuationRequest) -> ActuationResult:
        return ActuationResult(
            ok=True,
            adapter=self.name,
            mode=self.mode,
            action_id=request.action_id,
            target=dict(request.target),
            ttl_seconds=request.ttl_seconds,
            external_id=f"fake-gateway:{request.action_id}",
        )

    def rollback(self, request: ActuationRequest) -> ActuationResult:
        return self.apply(request)

    def health(self) -> dict:
        return {"status": "ok", "mode": self.mode}

BASE_DIR = Path(__file__).resolve().parents[1]
EXCYTIN_SCENARIO = BASE_DIR / "scenarios" / "excytin_38" / "scenario.json"


class LocalAppApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self.scenario = run_scenario(self.db_path, EXCYTIN_SCENARIO)
        self.assertTrue(self.scenario["passed"])
        self.case_id = self.scenario["case_id"]
        self.snapshot = self.scenario["evidence_snapshot_hash"]
        self.server = FastApiTestServer(self.db_path)
        self.server.__enter__()
        self.base = self.server.base
        assert self.server.app is not None
        self.server.app.state.services.execution = _FakeGatewayActuator()
        self._saved_gate_env = os.environ.get("SOC_L1_MIN_PLATFORM_GROUPS")
        os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = "1"

    def tearDown(self) -> None:
        if self._saved_gate_env is None:
            os.environ.pop("SOC_L1_MIN_PLATFORM_GROUPS", None)
        else:
            os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = self._saved_gate_env
        self.server.__exit__(None, None, None)
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        actor: str | None = None,
        idempotency_key: str | None = None,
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
        if actor:
            headers["X-Actor"] = actor
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        request = urllib.request.Request(
            self.base + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def _request_raw(
        self, path: str, token: str | None = None
    ) -> tuple[int, str, str]:
        headers = {}
        bearer = ANALYST_TOKEN if token is None else token
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        request = urllib.request.Request(self.base + path, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return (
                    response.status,
                    response.headers.get("Content-Type", ""),
                    response.read().decode("utf-8"),
                )
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode("utf-8")

    def _case(self) -> dict:
        status, payload = self._request("GET", f"/v1/cases/{self.case_id}")
        self.assertEqual(status, 200, payload)
        return payload

    def _claim_id(self, payload: dict, text_fragment: str) -> str:
        for claim in payload["claims"]:
            if text_fragment in claim["text"]:
                return claim["claim_id"]
        self.fail(f"claim containing {text_fragment!r} not found")

    def _lower_claim_confidence(self, claim_id: str, value: float = 0.5) -> None:
        conn = core.connect()
        try:
            conn.execute(
                "UPDATE claims SET confidence = ? WHERE claim_id = ?",
                (value, claim_id),
            )
            conn.commit()
        finally:
            conn.close()

    def _action_body(
        self,
        claim_id: str,
        action_type: str,
        risk_tier: str,
        target_type: str,
        target_value: str,
        *,
        rollback: bool = True,
        key: str | None = None,
    ) -> dict:
        body = {
            "claim_id": claim_id,
            "action_type": action_type,
            "risk_tier": risk_tier,
            "target": {"type": target_type, "value": target_value},
            "params": {"test": True},
            "idempotency_key": key or uuid.uuid4().hex,
        }
        if rollback:
            body["rollback_plan"] = {
                "action": f"undo_{action_type}",
                "params": {"target": target_value},
                "estimated_seconds": 2,
            }
        return body

    def test_healthz_and_unknown_route(self) -> None:
        status, payload = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["db"], "ok")
        self.assertEqual(payload["version"], "0.6.0")

        status, payload = self._request("GET", "/v1/nope")
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"]["code"], "NOT_FOUND")

    def test_ui_static_assets_are_served(self) -> None:
        status, content_type, index = self._request_raw("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", content_type)
        self.assertIn("soc-agent", index)
        self.assertIn('/static/app.js', index)

        status, content_type, script = self._request_raw("/static/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", content_type)
        self.assertIn("renderRoute", script)
        self.assertIn("/v1/cases/", script)
        self.assertIn("case-tabs", script)
        self.assertIn("severityBadge", script)

        status, content_type, styles = self._request_raw("/static/styles.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", content_type)
        self.assertIn(".workspace-grid", styles)
        self.assertIn(".case-tabs", styles)
        self.assertIn('.severity[data-severity="high"]', styles)

    def test_case_detail_has_state_version_claims_and_actions(self) -> None:
        case = self._case()
        self.assertEqual(case["case_id"], self.case_id)
        self.assertGreaterEqual(case["state_version"], 1)
        self.assertEqual(case["evidence_count"], 16)
        self.assertEqual(len(case["claims"]), 5)
        self.assertEqual(case["actions"], [])
        self.assertTrue(case["evidence_snapshot_hash"].startswith("sha256:"))

    def test_graph_report_and_audit_verification(self) -> None:
        status, graph = self._request("GET", f"/v1/cases/{self.case_id}/graph")
        self.assertEqual(status, 200, graph)
        self.assertGreaterEqual(len(graph["nodes"]), 10)
        self.assertGreaterEqual(len(graph["edges"]), 10)
        node_types = {node["type"] for node in graph["nodes"]}
        self.assertTrue({"case", "evidence", "claim", "entity"}.issubset(node_types))

        status, report = self._request("GET", f"/v1/cases/{self.case_id}/report")
        self.assertEqual(status, 200, report)
        self.assertEqual(report["case"]["case_id"], self.case_id)
        self.assertEqual(len(report["evidence"]), 16)
        self.assertEqual(len(report["claims"]), 5)
        self.assertTrue(report["audit"]["chain_valid"])
        self.assertGreater(report["audit"]["event_count"], 0)

        status, audit = self._request(
            "GET", f"/v1/cases/{self.case_id}/audit/verify"
        )
        self.assertEqual(status, 200, audit)
        self.assertTrue(audit["valid"])
        self.assertEqual(audit["first_broken_seq"], None)
        self.assertEqual(audit["event_count"], report["audit"]["event_count"])

        status, content_type, markdown = self._request_raw(
            f"/v1/cases/{self.case_id}/report?format=markdown"
        )
        self.assertEqual(status, 200)
        self.assertIn("text/markdown", content_type)
        self.assertIn(f"# Case {self.case_id}", markdown)
        self.assertIn("## Claims", markdown)
        self.assertIn("Chain valid: true", markdown)

    def test_claim_verification(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, claim = self._request(
            "POST", f"/v1/cases/{self.case_id}/claims/{claim_id}/verify"
        )
        self.assertEqual(status, 200, claim)
        self.assertEqual(claim["claim_id"], claim_id)
        self.assertEqual(claim["status"], "supported")
        self.assertTrue(claim["evidence_ids"])
        self.assertIn("checks", claim["verifier_notes"])

    def test_agent_propose_endpoint(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, claim = self._request(
            "POST", f"/v1/cases/{self.case_id}/claims/{claim_id}/verify"
        )
        self.assertEqual(status, 200, claim)
        self._lower_claim_confidence(claim_id)
        conn = core.connect()
        try:
            core.append_audit(
                conn,
                self.case_id,
                "trace-agent-propose-test",
                "agent:investigator",
                "investigate.llm_analysis",
                {
                    "ok": True,
                    "recommendation": {
                        "action": "isolate_host",
                        "target": {"type": "host", "value": "win10e"},
                        "reason": "test recommendation",
                    },
                },
            )
            conn.commit()
        finally:
            conn.close()

        status, payload = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/agent-propose",
            {},
            actor="user:analyst",
        )
        self.assertEqual(status, 201, payload)
        self.assertTrue(payload["proposed"])
        self.assertEqual(payload["action"]["requested_by"], "agent:responder")
        self.assertEqual(payload["action"]["status"], "pending_approval")
        self.assertEqual(self._case()["status"], "awaiting_approval")

    def test_agent_propose_without_analysis(self) -> None:
        status, payload = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/agent-propose",
            {},
            actor="user:analyst",
        )
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["proposed"])

    def test_natural_language_action_l2_pending(self) -> None:
        from unittest import mock

        from soc_agent.domain import llm_config as bare_llm

        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, claim = self._request(
            "POST", f"/v1/cases/{self.case_id}/claims/{claim_id}/verify"
        )
        self.assertEqual(status, 200, claim)
        self._lower_claim_confidence(claim_id)

        def fake_chat(conn, messages, *, max_tokens=None):
            return {
                "text": json.dumps(
                    {
                        "action_type": "isolate_host",
                        "target_value": "win10e",
                        "claim_id": claim_id,
                        "reason": "isolate the compromised host",
                    }
                ),
                "model": "fake-model",
                "finish_reason": "stop",
                "input_tokens": 5,
                "output_tokens": 5,
                "latency_ms": 1,
            }

        with mock.patch.object(bare_llm, "chat", fake_chat):
            status, payload = self._request(
                "POST",
                f"/v1/cases/{self.case_id}/actions/natural-language",
                {"text": "把 win10e 隔离"},
                actor="user:analyst",
            )
        self.assertEqual(status, 201, payload)
        self.assertTrue(payload["proposed"])
        self.assertEqual(payload["action"]["requested_by"], "agent:responder")
        self.assertEqual(payload["action"]["status"], "pending_approval")
        self.assertEqual(self._case()["status"], "awaiting_approval")

    def test_natural_language_action_invalid_output(self) -> None:
        from unittest import mock

        from soc_agent.domain import llm_config as bare_llm

        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, claim = self._request(
            "POST", f"/v1/cases/{self.case_id}/claims/{claim_id}/verify"
        )
        self.assertEqual(status, 200, claim)

        def fake_chat(conn, messages, *, max_tokens=None):
            return {"text": "not json at all"}

        with mock.patch.object(bare_llm, "chat", fake_chat):
            status, payload = self._request(
                "POST",
                f"/v1/cases/{self.case_id}/actions/natural-language",
                {"text": "处理一下"},
                actor="user:analyst",
            )
        self.assertEqual(status, 422, payload)

    def test_l1_action_execute_and_rollback(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        body = self._action_body(
            claim_id, "block_ip", "L1", "ip", "198.51.100.45"
        )
        status, action = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            body,
            actor="user:analyst",
        )
        self.assertEqual(status, 201, action)
        self.assertEqual(action["status"], "approved")
        self.assertNotIn("approval", action)

        status, executed = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/execute",
            {"dry_run": False},
            actor="user:analyst",
            idempotency_key=uuid.uuid4().hex,
        )
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "executed")
        self.assertTrue(executed["executed_at"])

        status, rolled_back = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/rollback",
            {"reason": "test rollback"},
            actor="user:analyst",
            idempotency_key=uuid.uuid4().hex,
        )
        self.assertEqual(status, 200, rolled_back)
        self.assertEqual(rolled_back["status"], "rolled_back")

        status, audit = self._request(
            "GET", f"/v1/cases/{self.case_id}/audit/verify"
        )
        self.assertEqual(status, 200)
        self.assertTrue(audit["valid"])

    def test_l2_action_requires_distinct_approver(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        self._lower_claim_confidence(claim_id)
        body = self._action_body(
            claim_id, "isolate_host", "L2", "host", "win10e"
        )
        status, action = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            body,
            actor="user:analyst",
        )
        self.assertEqual(status, 201, action)
        self.assertEqual(action["status"], "pending_approval")

        status, approved = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/approve",
            {
                "decision": "approved",
                "reason": "contain host",
                "evidence_snapshot_hash": self.snapshot,
            },
            token=APPROVER_TOKEN,
            actor="user:approver",
        )
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approval"]["approver"], "user:approver")
        self.assertTrue(approved["approval"]["expires_at"])

        status, executed = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/execute",
            {"dry_run": False},
            token=APPROVER_TOKEN,
            actor="user:approver",
            idempotency_key=uuid.uuid4().hex,
        )
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "executed")

    def test_l3_and_protected_target_are_blocked(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")

        status, l3 = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "wipe_host", "L3", "host", "win10e", rollback=False),
            actor="user:analyst",
        )
        self.assertEqual(status, 201, l3)
        self.assertEqual(l3["status"], "blocked_by_policy")

        status, protected = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "isolate_host", "L2", "host", "dc-01"),
            actor="user:analyst",
        )
        self.assertEqual(status, 201, protected)
        self.assertEqual(protected["status"], "blocked_by_policy")

    def test_close_checks_state_version_and_increments_it(self) -> None:
        case = self._case()
        old_version = case["state_version"]
        body = {
            "resolution": "true_positive",
            "reason": "contained and verified",
            "expected_state_version": old_version + 1,
        }
        status, conflict = self._request(
            "POST", f"/v1/cases/{self.case_id}/close", body
        )
        self.assertEqual(status, 409, conflict)
        self.assertEqual(conflict["error"]["code"], "CONFLICT")
        self.assertEqual(conflict["error"]["details"]["actual"], old_version)

        body["expected_state_version"] = old_version
        status, closed = self._request(
            "POST", f"/v1/cases/{self.case_id}/close", body
        )
        self.assertEqual(status, 200, closed)
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(closed["resolution"], "true_positive")
        self.assertEqual(closed["state_version"], old_version + 1)
        self.assertTrue(closed["closed_at"])

        status, again = self._request(
            "POST", f"/v1/cases/{self.case_id}/close", body
        )
        self.assertEqual(status, 409, again)

        status, audit = self._request(
            "GET", f"/v1/cases/{self.case_id}/audit"
        )
        self.assertEqual(status, 200)
        self.assertTrue(audit["chain_valid"])
        self.assertEqual(audit["items"][-1]["event_type"], "case.closed")

    def test_missing_or_invalid_token_is_unauthorized(self) -> None:
        status, payload = self._request(
            "GET", f"/v1/cases/{self.case_id}", token=""
        )
        self.assertEqual(status, 401, payload)
        self.assertEqual(payload["error"]["code"], "UNAUTHORIZED")
        self.assertEqual(payload["error"]["message"], "authentication required")

        status, payload = self._request(
            "GET", f"/v1/cases/{self.case_id}", token="definitely-not-a-token"
        )
        self.assertEqual(status, 401, payload)
        self.assertEqual(payload["error"]["code"], "UNAUTHORIZED")

        status, payload = self._request("GET", "/healthz", token="")
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["status"], "ok")

    def test_me_returns_static_identity_for_ui_login_fallback(self) -> None:
        status, payload = self._request("GET", "/v1/me")
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["actor_id"], "user:analyst")
        self.assertEqual(payload["role"], "analyst")
        self.assertEqual(payload["source"], "static")

    def test_actor_header_must_match_token_identity(self) -> None:
        status, payload = self._request(
            "GET", f"/v1/cases/{self.case_id}", actor="user:approver"
        )
        self.assertEqual(status, 403, payload)
        self.assertEqual(payload["error"]["code"], "FORBIDDEN")
        self.assertEqual(
            payload["error"]["message"],
            "actor header does not match token identity",
        )

        status, payload = self._request(
            "GET", f"/v1/cases/{self.case_id}", token=APPROVER_TOKEN
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["case_id"], self.case_id)

        status, payload = self._request(
            "GET",
            f"/v1/cases/{self.case_id}",
            token=APPROVER_TOKEN,
            actor="user:approver",
        )
        self.assertEqual(status, 200, payload)

    def test_role_matrix_requires_approver_for_approval(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, action = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "isolate_host", "L2", "host", "win10e"),
            actor="user:analyst",
        )
        self.assertEqual(status, 201, action)

        status, denied = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/approve",
            {
                "decision": "approved",
                "reason": "analyst cannot approve",
                "evidence_snapshot_hash": self.snapshot,
            },
            actor="user:analyst",
        )
        self.assertEqual(status, 403, denied)
        self.assertEqual(denied["error"]["code"], "FORBIDDEN")
        self.assertTrue(
            denied["error"]["message"].startswith("role analyst"),
            denied["error"]["message"],
        )

        status, denied = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "block_ip", "L1", "ip", "198.51.100.45"),
            token=APPROVER_TOKEN,
            actor="user:approver",
        )
        self.assertEqual(status, 403, denied)
        self.assertTrue(
            denied["error"]["message"].startswith("role approver"),
            denied["error"]["message"],
        )

    def test_cases_cursor_pagination_round_trip(self) -> None:
        for index in range(3):
            self._ingest_alert(
                f"page-dedup-{index}-{uuid.uuid4().hex}", f"pagination {index}"
            )
        self._clone_case("new")

        conn = core.connect()
        try:
            expected = {
                row["id"] for row in conn.execute("SELECT id FROM cases")
            }
        finally:
            conn.close()
        self.assertGreaterEqual(len(expected), 4)

        seen = []
        cursor = None
        pages = 0
        while True:
            path = "/v1/cases?limit=1"
            if cursor:
                path += f"&cursor={urllib.parse.quote(cursor)}"
            status, payload = self._request("GET", path)
            self.assertEqual(status, 200, payload)
            pages += 1
            self.assertEqual(len(payload["items"]), 1, payload)
            seen.append(payload["items"][0]["case_id"])
            cursor = payload.get("next_cursor")
            if not cursor:
                break
            self.assertLess(pages, 50)

        self.assertEqual(len(seen), len(set(seen)), seen)
        self.assertEqual(set(seen), expected)

    def test_garbage_cursor_is_rejected(self) -> None:
        status, payload = self._request("GET", "/v1/cases?cursor=not-a-cursor")
        self.assertEqual(status, 400, payload)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")

        out_of_range = base64.urlsafe_b64encode(b"offset:100001").decode("ascii")
        status, payload = self._request(
            "GET", f"/v1/cases?cursor={urllib.parse.quote(out_of_range)}"
        )
        self.assertEqual(status, 400, payload)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")

    def _clone_case(self, status: str) -> str:
        conn = core.connect()
        try:
            src = conn.execute(
                "SELECT * FROM cases WHERE id = ?", (self.case_id,)
            ).fetchone()
            new_id = str(uuid.uuid4())
            values = {key: src[key] for key in src.keys()}
            values["id"] = new_id
            values["status"] = status
            values["state_version"] = 1
            values["resolution"] = None
            values["closed_at"] = None
            conn.execute(
                f"INSERT INTO cases ({', '.join(values)}) "
                f"VALUES ({', '.join('?' * len(values))})",
                list(values.values()),
            )
            conn.commit()
        finally:
            conn.close()
        return new_id

    def _ingest_alert(self, dedup_key: str, title: str) -> dict:
        body = {
            "alert_id": str(uuid.uuid4()),
            "source": "edr",
            "source_type": "edr",
            "title": title,
            "severity": "high",
            "observed_at": "2026-01-01T00:00:00.000Z",
            "raw_ref": f"edr://{dedup_key}",
            "dedup_key": dedup_key,
            "entities": [{"type": "host", "value": "win10-f"}],
        }
        status, payload = self._request("POST", "/v1/alerts", body)
        self.assertEqual(status, 202, payload)
        return payload

    def test_triage_and_investigation_transitions(self) -> None:
        seeded = self._ingest_alert("t-dedup-001", "fresh case for triage")
        case_id = seeded["case_id"]

        status, triaged = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 202, triaged)
        self.assertEqual(triaged["status"], "triaged")

        status, again = self._request("POST", f"/v1/cases/{case_id}/triage", {})
        self.assertEqual(status, 409, again)
        self.assertEqual(again["error"]["code"], "CONFLICT")

        status, investigating = self._request(
            "POST", f"/v1/cases/{case_id}/investigations", {}
        )
        self.assertEqual(status, 202, investigating)
        self.assertEqual(investigating["status"], "investigating")

        status, repeat = self._request(
            "POST", f"/v1/cases/{case_id}/investigations", {}
        )
        self.assertEqual(status, 202, repeat)
        self.assertEqual(repeat["status"], "investigating")

        status, rejected = self._request(
            "POST", f"/v1/cases/{case_id}/triage", {"priority": "highest"}
        )
        self.assertEqual(status, 400, rejected)

    def test_failed_investigation_releases_to_triaged_and_can_restart(
        self,
    ) -> None:
        saved = os.environ.pop("SOC_LOGHUB_URL", None)
        try:
            seeded = self._ingest_alert(
                "t-failed-001", "case for failed investigation"
            )
            case_id = seeded["case_id"]

            status, triaged = self._request(
                "POST", f"/v1/cases/{case_id}/triage", {}
            )
            self.assertEqual(status, 202, triaged)

            status, investigating = self._request(
                "POST", f"/v1/cases/{case_id}/investigations", {}
            )
            self.assertEqual(status, 202, investigating)
            self.assertEqual(investigating["status"], "investigating")

            deadline = time.monotonic() + 15
            current_status = investigating["status"]
            while current_status != "triaged" and time.monotonic() < deadline:
                time.sleep(0.05)
                _, current = self._request("GET", f"/v1/cases/{case_id}")
                current_status = current["status"]
            self.assertEqual(current_status, "triaged")

            status, again = self._request(
                "POST", f"/v1/cases/{case_id}/investigations", {}
            )
            self.assertEqual(status, 202, again)
            self.assertEqual(again["status"], "investigating")
        finally:
            if saved is not None:
                os.environ["SOC_LOGHUB_URL"] = saved

    def test_startup_recovery_releases_stuck_investigating(self) -> None:
        seeded = self._ingest_alert("t-stuck-001", "case stuck investigating")
        case_id = seeded["case_id"]
        conn = core.connect()
        try:
            conn.execute(
                "UPDATE cases SET status = 'investigating' WHERE id = ?",
                (case_id,),
            )
            conn.commit()
        finally:
            conn.close()

        self.server.__exit__(None, None, None)
        self.server = FastApiTestServer(self.db_path)
        self.server.__enter__()
        self.base = self.server.base

        status, current = self._request("GET", f"/v1/cases/{case_id}")
        self.assertEqual(status, 200, current)
        self.assertEqual(current["status"], "triaged")

    def test_idempotent_replay_same_body_returns_same_action(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        body = self._action_body(claim_id, "isolate_host", "L2", "host", "win10e")
        body["idempotency_key"] = "replay-test-0001"
        status, first = self._request(
            "POST", f"/v1/cases/{self.case_id}/actions", body, actor="user:analyst"
        )
        self.assertEqual(status, 201, first)

        status, replay = self._request(
            "POST", f"/v1/cases/{self.case_id}/actions", body, actor="user:analyst"
        )
        self.assertEqual(status, 201, replay)
        self.assertEqual(replay["action_id"], first["action_id"])

    def test_idempotency_conflict_on_mutated_body(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        body = self._action_body(claim_id, "isolate_host", "L2", "host", "win10e")
        body["idempotency_key"] = "mutated-test-001"
        status, first = self._request(
            "POST", f"/v1/cases/{self.case_id}/actions", body, actor="user:analyst"
        )
        self.assertEqual(status, 201, first)

        mutated = dict(body, action_type="quarantine_file")
        status, conflict = self._request(
            "POST", f"/v1/cases/{self.case_id}/actions", mutated, actor="user:analyst"
        )
        self.assertEqual(status, 409, conflict)
        self.assertEqual(conflict["error"]["code"], "IDEMPOTENCY_CONFLICT")

        status, dedup = self._request(
            "POST", f"/v1/cases/{self.case_id}/actions", body, actor="user:analyst"
        )
        self.assertEqual(status, 201, dedup)
        self.assertEqual(dedup["action_id"], first["action_id"])

    def test_close_rejects_disallowed_statuses(self) -> None:
        fresh_id = self._clone_case("new")
        status, conflict = self._request(
            "POST",
            f"/v1/cases/{fresh_id}/close",
            {
                "resolution": "true_positive",
                "reason": "close from new",
                "expected_state_version": 1,
            },
        )
        self.assertEqual(status, 409, conflict)
        self.assertEqual(conflict["error"]["message"], "close not allowed from status new")

        for allowed_status in (
            "investigating",
            "verifying",
            "awaiting_approval",
            "contained",
            "needs_human",
            "triaged",
        ):
            allowed_id = self._clone_case(allowed_status)
            status, closed = self._request(
                "POST",
                f"/v1/cases/{allowed_id}/close",
                {
                    "resolution": "true_positive",
                    "reason": f"close from {allowed_status}",
                    "expected_state_version": 1,
                },
            )
            self.assertEqual(status, 200, closed)
            self.assertEqual(closed["status"], "closed")

    def test_actions_frozen_after_close(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        self._lower_claim_confidence(claim_id)
        status, action = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "isolate_host", "L2", "host", "win10e"),
            actor="user:analyst",
        )
        self.assertEqual(status, 201, action)
        action_id = action["action_id"]
        self.assertEqual(action["status"], "pending_approval")

        status, current = self._request("GET", f"/v1/cases/{self.case_id}")
        self.assertEqual(status, 200, current)
        self.assertEqual(current["status"], "awaiting_approval")
        status, closed = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/close",
            {
                "resolution": "true_positive",
                "reason": "freeze after close",
                "expected_state_version": current["state_version"],
            },
        )
        self.assertEqual(status, 200, closed)

        status, propose_denied = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "block_ip", "L1", "ip", "198.51.100.45"),
            actor="user:analyst",
        )
        self.assertEqual(status, 409, propose_denied)
        self.assertEqual(propose_denied["error"]["message"], "case is closed")

        status, approve_denied = self._request(
            "POST",
            f"/v1/actions/{action_id}/approve",
            {
                "decision": "approved",
                "reason": "after close",
                "evidence_snapshot_hash": self.snapshot,
            },
            token=APPROVER_TOKEN,
            actor="user:approver",
        )
        self.assertEqual(status, 409, approve_denied)
        self.assertEqual(approve_denied["error"]["message"], "case is closed")

        status, execute_denied = self._request(
            "POST", f"/v1/actions/{action_id}/execute", {"dry_run": False}
        )
        self.assertEqual(status, 409, execute_denied)
        self.assertEqual(execute_denied["error"]["message"], "case is closed")

        status, rollback_denied = self._request(
            "POST",
            f"/v1/actions/{action_id}/rollback",
            {"reason": "after close", "idempotency_key": "rollback-frozen-1"},
        )
        self.assertEqual(status, 409, rollback_denied)
        self.assertEqual(rollback_denied["error"]["message"], "case is closed")

        status, audit = self._request("GET", f"/v1/cases/{self.case_id}/audit/verify")
        self.assertEqual(status, 200)
        self.assertTrue(audit["valid"])

    def test_rollback_idempotent_replay(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, action = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "block_ip", "L1", "ip", "198.51.100.45"),
            actor="user:analyst",
        )
        self.assertEqual(status, 201, action)
        self.assertEqual(action["status"], "approved")

        status, executed = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/execute",
            {"dry_run": False},
            idempotency_key=uuid.uuid4().hex,
        )
        self.assertEqual(status, 200, executed)

        status, rolled = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/rollback",
            {"reason": "wrong host", "idempotency_key": "rollback-replay-1"},
        )
        self.assertEqual(status, 200, rolled)
        self.assertEqual(rolled["status"], "rolled_back")

        status, replay = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/rollback",
            {"reason": "client retry", "idempotency_key": "rollback-replay-1"},
        )
        self.assertEqual(status, 200, replay)
        self.assertEqual(replay["action_id"], action["action_id"])
        self.assertEqual(replay["status"], "rolled_back")

        status, mismatch = self._request(
            "POST",
            f"/v1/actions/{action['action_id']}/rollback",
            {"reason": "different key", "idempotency_key": "rollback-other-2"},
        )
        self.assertEqual(status, 409, mismatch)

    def test_execute_race_single_side_effect(self) -> None:
        case = self._case()
        claim_id = self._claim_id(case, "process injection")
        status, action = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            self._action_body(claim_id, "block_ip", "L1", "ip", "198.51.100.45"),
            actor="user:analyst",
        )
        self.assertEqual(status, 201, action)
        self.assertEqual(action["status"], "approved")

        results: list[tuple[int, dict | None]] = []
        errors: list[Exception] = []
        barrier = threading.Barrier(2)

        def execute_runner() -> None:
            try:
                barrier.wait(timeout=5)
                results.append(
                    self._request(
                        "POST",
                        f"/v1/actions/{action['action_id']}/execute",
                        {"dry_run": False},
                    )
                )
            except Exception as exc:  # surfaced through assertions below
                errors.append(exc)

        threads = [threading.Thread(target=execute_runner) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(errors, [], errors)
        self.assertEqual(len(results), 2, results)

        winner = [body for code, body in results if code == 200]
        loser_code = [code for code, _ in results if code != 200]
        self.assertEqual(len(winner), 1, results)
        self.assertEqual(winner[0]["status"], "executed")
        self.assertEqual(loser_code[0], 403, results)

        conn = sqlite3.connect(str(self.db_path))
        try:
            executed = conn.execute(
                "SELECT COUNT(*) FROM audit_events "
                "WHERE case_id = ? AND event_type = 'action.executed' "
                "AND payload LIKE ?",
                (self.case_id, f"%{action['action_id']}%"),
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(executed, 1, executed)


if __name__ == "__main__":
    unittest.main()
