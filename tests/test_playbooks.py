"""Playbook library and playbook-injection integration tests."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from soc_agent.domain import playbooks
from http_harness import ANALYST_TOKEN, APPROVER_TOKEN, FastApiTestServer
from soc_agent.domain.playbooks import (
    grade_recommendation,
    load_playbooks,
    match_playbooks,
    playbook_llm_context,
    playbook_policy,
)

BASE_DIR = Path(__file__).resolve().parents[1]
REAL_LIBRARY = BASE_DIR / "playbooks"

_SQL_PLAYBOOK = {
    "id": "sql_injection",
    "name": "SQL 注入",
    "version": 1,
    "match": {
        "rule_ids": ["942100", "1000001"],
        "patterns": ["(?i)union\\s+select"],
        "source_types": ["waf", "ndr"],
    },
    "investigation": {"llm_context": "关注 CRS 规则链与 payload 解码形态。"},
    "response": {
        "recommended_action": "block_ip",
        "risk_tier": "L1",
        "target_entity_type": "ip",
        "escalation_hint": "注入成功伴随外传时人工评估升级。",
    },
}


def _alert(**overrides) -> dict:
    alert = {
        "alert_id": "a1",
        "rule_id": "5760",
        "source_type": "identity",
        "title": "sshd: authentication failed.",
        "description": "Failed password for labadmin from 10.0.0.9",
    }
    alert.update(overrides)
    return alert


class PlaybookLibraryTest(unittest.TestCase):
    def test_real_library_loads_three_packages(self) -> None:
        playbooks_list = load_playbooks(REAL_LIBRARY)
        ids = [item["id"] for item in playbooks_list]
        self.assertEqual(
            ids, ["brute_force", "command_execution", "sql_injection"]
        )

    def test_malformed_and_duplicate_files_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "good.json").write_text(json.dumps(_SQL_PLAYBOOK), encoding="utf-8")
            (base / "broken.json").write_text("{not json", encoding="utf-8")
            (base / "missing_field.json").write_text(
                json.dumps({"id": "x", "name": "x"}), encoding="utf-8"
            )
            dup = dict(_SQL_PLAYBOOK)
            dup["id"] = "sql_injection"
            (base / "dup.json").write_text(json.dumps(dup), encoding="utf-8")
            loaded = load_playbooks(base)
            self.assertEqual([item["id"] for item in loaded], ["sql_injection"])

    def test_match_by_rule_id(self) -> None:
        matched = match_playbooks(
            [_alert(rule_id="942100", source_type="waf")], [_SQL_PLAYBOOK]
        )
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["id"], "sql_injection")
        self.assertEqual(matched[0]["matched_by"][0]["rule_id"], "942100")

    def test_match_by_pattern_fallback(self) -> None:
        matched = match_playbooks(
            [_alert(rule_id="unknown-1", title="Union Select probe", source_type="waf")],
            [_SQL_PLAYBOOK],
        )
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["matched_by"][0]["pattern"], "(?i)union\\s+select")

    def test_multiple_hits_aggregate_into_one_entry(self) -> None:
        matched = match_playbooks(
            [
                _alert(alert_id="a1", rule_id="942100", source_type="waf"),
                _alert(alert_id="a2", rule_id="1000001", source_type="ndr"),
            ],
            [_SQL_PLAYBOOK],
        )
        self.assertEqual(len(matched), 1)
        self.assertEqual(len(matched[0]["matched_by"]), 2)

    def test_no_match_returns_empty(self) -> None:
        self.assertEqual(match_playbooks([_alert()], [_SQL_PLAYBOOK]), [])

    def test_source_types_scope_the_match(self) -> None:
        self.assertEqual(
            match_playbooks(
                [_alert(rule_id="942100", source_type="identity")], [_SQL_PLAYBOOK]
            ),
            [],
        )
        matched = match_playbooks(
            [_alert(rule_id="942100", source_type="waf")], [_SQL_PLAYBOOK]
        )
        self.assertEqual(len(matched), 1)
        self.assertEqual(
            len(
                match_playbooks(
                    [_alert(rule_id="942100", source_type="")], [_SQL_PLAYBOOK]
                )
            ),
            1,
        )

    def test_policy_aggregation_and_grading(self) -> None:
        matched = [{"id": "sql_injection", "response": _SQL_PLAYBOOK["response"]}]
        policy = playbook_policy(matched)
        assert policy is not None
        self.assertEqual(policy["actions"], ["block_ip"])
        self.assertEqual(policy["risk_tiers"], ["L1"])
        self.assertTrue(policy["escalation_hints"])

        self.assertEqual(grade_recommendation(matched, {"action": "block_ip"}), "on_policy")
        self.assertEqual(
            grade_recommendation(matched, {"action": "isolate_host"}), "off_policy"
        )
        self.assertIsNone(grade_recommendation([], {"action": "block_ip"}))
        self.assertIsNone(grade_recommendation(matched, None))

    def test_llm_context_from_real_library(self) -> None:
        matched = match_playbooks([_alert(rule_id="5763", title="sshd brute force")])
        self.assertEqual([entry["id"] for entry in matched], ["brute_force"])
        context = playbook_llm_context(matched)
        self.assertIn("暴力破解", context)
        self.assertIn("成功登录", context)
        policy = playbook_policy(matched)
        assert policy is not None
        self.assertEqual(policy["actions"], ["block_ip"])

    def test_invalid_regex_is_reported_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            broken = dict(_SQL_PLAYBOOK)
            broken["id"] = "broken_regex"
            broken["match"] = {"patterns": ["("]}
            (base / "broken_regex.json").write_text(
                json.dumps(broken), encoding="utf-8"
            )
            (base / "good.json").write_text(
                json.dumps(_SQL_PLAYBOOK), encoding="utf-8"
            )
            entries, errors = playbooks.scan_playbooks(base)
            self.assertEqual([item["playbook"]["id"] for item in entries], ["sql_injection"])
            self.assertEqual([item["file"] for item in errors], ["broken_regex.json"])


class PlaybookApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.server = FastApiTestServer(Path(self.tmp.name) / "playbooks.db")
        self.server.__enter__()
        self.base = self.server.base

    def tearDown(self) -> None:
        self.server.__exit__(None, None, None)
        self.tmp.cleanup()

    def _request(self, path: str, *, token: str = ANALYST_TOKEN) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.base + path, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_library_lists_validated_playbooks(self) -> None:
        status, payload = self._request("/v1/playbooks")
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 3)
        self.assertEqual(payload["directory"], "playbooks")
        self.assertEqual(
            [item["id"] for item in payload["playbooks"]],
            ["brute_force", "command_execution", "sql_injection"],
        )
        self.assertEqual(payload["errors"], [])
        sql = next(item for item in payload["playbooks"] if item["id"] == "sql_injection")
        self.assertEqual(sql["file"], "sql_injection.json")
        self.assertEqual(sql["response"]["risk_tier"], "L1")
        self.assertIn("942100", sql["match"]["rule_ids"])

    def test_match_by_rule_id_returns_policy(self) -> None:
        status, payload = self._request("/v1/playbooks/match?rule_id=942100")
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in payload["matched"]], ["sql_injection"])
        self.assertEqual(payload["policy"]["actions"], ["block_ip"])
        self.assertEqual(payload["policy"]["risk_tiers"], ["L1"])
        self.assertTrue(payload["policy"]["escalation_hints"])

    def test_match_by_pattern_fallback(self) -> None:
        status, payload = self._request(
            "/v1/playbooks/match?title=Union%20Select%20probe"
        )
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in payload["matched"]], ["sql_injection"])
        self.assertEqual(
            payload["matched"][0]["matched_by"][0]["pattern"], "(?i)union\\s+select"
        )

    def test_match_without_criteria_is_rejected(self) -> None:
        status, payload = self._request("/v1/playbooks/match")
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")

    def test_approver_can_read_the_library(self) -> None:
        status, payload = self._request("/v1/playbooks", token=APPROVER_TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 3)

    def test_unauthenticated_read_is_rejected(self) -> None:
        status, payload = self._request("/v1/playbooks", token="")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"]["code"], "UNAUTHORIZED")


class PlaybookInjectionTest(unittest.TestCase):
    """Integration: matched playbooks reach the prompt, audit and summary."""

    def setUp(self) -> None:
        import os

        from soc_agent import core
        from soc_agent.scenario_runner import run_scenario

        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        scenario = run_scenario(self.db_path, BASE_DIR / "scenarios" / "excytin_38" / "scenario.json")
        self.assertTrue(scenario["passed"])
        self.case_id = scenario["case_id"]
        self._saved_url = os.environ.get("SOC_LOGHUB_URL")
        self._saved_sources = os.environ.get("SOC_INVESTIGATION_SOURCES")
        self._saved_llm_key = os.environ.get("SOC_LLM_API_KEY")
        os.environ["SOC_LLM_API_KEY"] = "sk-test"
        os.environ["SOC_LOGHUB_URL"] = "http://loghub.test"
        os.environ["SOC_INVESTIGATION_SOURCES"] = "ndr"

    def tearDown(self) -> None:
        import os

        from soc_agent import core

        if self._saved_url is None:
            os.environ.pop("SOC_LOGHUB_URL", None)
        else:
            os.environ["SOC_LOGHUB_URL"] = self._saved_url
        if self._saved_sources is None:
            os.environ.pop("SOC_INVESTIGATION_SOURCES", None)
        else:
            os.environ["SOC_INVESTIGATION_SOURCES"] = self._saved_sources
        if self._saved_llm_key is None:
            os.environ.pop("SOC_LLM_API_KEY", None)
        else:
            os.environ["SOC_LLM_API_KEY"] = self._saved_llm_key
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def test_match_reaches_prompt_audit_and_summary(self) -> None:
        from soc_agent.domain import llm_config as llm
        from soc_agent import core
        from soc_agent.domain.loghub_investigator import run_investigation

        conn = core.connect()
        try:
            llm.save_config(
                conn,
                {
                    "base_url": "https://llm.test/v1",
                    "api_key": "sk-test",
                    "model": "test-model",
                    "enabled": True,
                },
                "test",
            )
        finally:
            conn.close()

        analysis_json = json.dumps(
            {
                "summary": "模型结论。",
                "claims": [],
                "severity": "high",
                "recommendation": {"action": "block_ip", "target": "10.0.0.9", "reason": "策略一致"},
            }
        )
        captured: dict = {}

        def fake_chat(conn_ref, messages, max_tokens=None):  # type: ignore[no-untyped-def]
            captured["system"] = messages[0]["content"]
            return {
                "text": analysis_json,
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 10,
                "output_tokens": 5,
                "latency_ms": 20,
            }

        fake_match = [
            {
                "id": "sql_injection",
                "name": "SQL 注入",
                "version": 1,
                "matched_by": [{"alert_id": "a1", "rule_id": "942100"}],
                "response": _SQL_PLAYBOOK["response"],
            }
        ]

        with mock.patch.object(
            core,
            "connect",
            side_effect=lambda *a, **kw: core.db_backend.connect(self.db_path),
        ):
            with mock.patch(
                "soc_agent.domain.loghub_investigator._collect_hits",
                return_value=([], 0, {}),
            ):
                with mock.patch.object(llm, "chat", fake_chat):
                    with mock.patch(
                        "soc_agent.domain.playbooks.match_playbooks",
                        return_value=fake_match,
                    ):
                        summary = run_investigation(
                            core.connect(),
                            self.case_id,
                            "trace-pb-1",
                            "service:investigator",
                        )

        self.assertEqual(summary["playbooks"][0]["id"], "sql_injection")
        self.assertIn("SQL 注入", captured["system"])
        self.assertIn("技能包领域上下文", captured["system"])
        self.assertIn("处置策略", captured["system"])

        conn = core.connect()
        try:
            events = conn.execute(
                "SELECT payload FROM audit_events WHERE case_id = ? AND event_type IN "
                "('investigate.playbook_matched', 'investigate.llm_analysis') "
                "ORDER BY event_seq",
                (self.case_id,),
            ).fetchall()
            payloads = [json.loads(row["payload"]) for row in events]
            pb_event = [p for p in payloads if "playbooks" in p]
            llm_event = [p for p in payloads if "playbook_policy" in p]
            self.assertEqual(len(pb_event), 1)
            self.assertEqual(pb_event[0]["playbooks"][0]["id"], "sql_injection")
            self.assertEqual(len(llm_event), 1)
            self.assertEqual(llm_event[0]["playbook_policy"], "on_policy")
        finally:
            conn.close()
