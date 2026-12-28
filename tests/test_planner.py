"""LLM investigation planning: bounded sources/window/focus with fallback."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from soc_agent.domain import loghub_investigator as investigator
from soc_agent.domain import llm_config as llm
from soc_agent import core
from soc_agent.domain.evidence import parse_iso
from soc_agent.domain.loghub_investigator import run_investigation
from soc_agent.scenario_runner import run_scenario

BASE_DIR = Path(__file__).resolve().parents[1]
EXCYTIN_SCENARIO = BASE_DIR / "scenarios" / "excytin_38" / "scenario.json"


def _plan_json(sources: list[str], window_minutes: int = 90) -> str:
    return json.dumps(
        {
            "objective": "确认注入是否成功并读取敏感表",
            "sources": sources,
            "window_minutes": window_minutes,
            "focus_entities": [],
            "rationale": "优先看 WAF 与 NDR 的同一源 IP 活动。",
        }
    )


def _analysis_json() -> str:
    return json.dumps(
        {
            "summary": "模型认为这是一次真实的 SQL 注入尝试。",
            "claims": [{"text": "源 IP 在窗口内多次尝试注入。"}],
            "severity": "high",
            "recommendation": {
                "action": "block_ip",
                "target": {"type": "ip", "value": "10.224.182.247"},
                "reason": "持续注入",
            },
        }
    )


class PlannerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        scenario = run_scenario(self.db_path, EXCYTIN_SCENARIO)
        self.assertTrue(scenario["passed"])
        self.case_id = scenario["case_id"]
        self._saved_env = {
            key: os.environ.get(key)
            for key in (
                "SOC_LOGHUB_URL",
                "SOC_INVESTIGATION_SOURCES",
                "SOC_INVESTIGATION_WINDOW_MINUTES",
                "SOC_LLM_API_KEY",
            )
        }
        os.environ["SOC_LLM_API_KEY"] = "sk-test"
        os.environ["SOC_LOGHUB_URL"] = "http://loghub.test"
        os.environ["SOC_INVESTIGATION_SOURCES"] = "edr,ndr,identity,waf"
        os.environ["SOC_INVESTIGATION_WINDOW_MINUTES"] = "30"
        conn = core.connect()
        try:
            self.alert_row = conn.execute(
                "SELECT * FROM alerts WHERE case_id = ? ORDER BY observed_at LIMIT 1",
                (self.case_id,),
            ).fetchone()
        finally:
            conn.close()
        self.assertTrue(self.alert_row is not None)
        conn = core.connect()
        try:
            self.observed = [
                parse_iso(row["observed_at"])
                for row in conn.execute(
                    "SELECT observed_at FROM alerts WHERE case_id = ?",
                    (self.case_id,),
                ).fetchall()
            ]
        finally:
            conn.close()
        payload = json.loads(self.alert_row["payload"])
        self.entity = (payload.get("entities") or [{"type": "ip", "value": "10.0.0.9"}])[0]
        self._configure_llm()

    def tearDown(self) -> None:
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def _configure_llm(self) -> None:
        conn = core.connect()
        try:
            llm.save_config(
                conn,
                {
                    "base_url": "https://llm.test/v1",
                    "api_key": "sk-test",
                    "model": "test-model",
                    "enabled": True,
                    "analysis_mode": "auto",
                    "max_tokens": 2048,
                },
                "test",
            )
        finally:
            conn.close()

    def _chat(self, plan_text: str):
        def fake_chat(conn_ref, messages, max_tokens=None):  # type: ignore[no-untyped-def]
            system = messages[0]["content"]
            text = plan_text if "Planner" in system else _analysis_json()
            return {
                "text": text,
                "model": "test-model",
                "finish_reason": "stop",
                "input_tokens": 100,
                "output_tokens": 40,
                "latency_ms": 200,
            }

        return fake_chat

    def _plan_event(self) -> dict:
        conn = core.connect()
        try:
            row = conn.execute(
                "SELECT payload FROM audit_events WHERE case_id = ? "
                "AND event_type = 'investigate.plan' ORDER BY event_seq DESC LIMIT 1",
                (self.case_id,),
            ).fetchone()
            return json.loads(row["payload"]) if row else {}
        finally:
            conn.close()

    def test_plan_controls_sources_window_and_focus(self) -> None:
        plan_text = json.dumps(
            {
                "objective": "确认注入是否成功",
                "sources": ["waf", "ndr"],
                "window_minutes": 90,
                "focus_entities": [
                    {"type": self.entity["type"], "value": self.entity["value"]}
                ],
                "rationale": "看同一源 IP 的 WAF 与 NDR 活动。",
            }
        )
        captured: dict = {}

        def fake_collect(base_url, token, sources, window, entities, max_per_source):  # type: ignore[no-untyped-def]
            captured["sources"] = list(sources)
            captured["window"] = dict(window)
            captured["entities"] = list(entities)
            return [], 0, {"waf": {"ok": True, "hits": 0}}

        with mock.patch.object(llm, "chat", side_effect=self._chat(plan_text)):
            with mock.patch.object(investigator, "_collect_hits", fake_collect):
                summary = run_investigation(
                    core.connect(), self.case_id, "trace-plan-1", "service:investigator"
                )

        self.assertEqual(captured["sources"], ["waf", "ndr"])
        self.assertEqual(
            parse_iso(captured["window"]["from"]),
            min(self.observed) - timedelta(minutes=90),
        )
        self.assertEqual(
            parse_iso(captured["window"]["to"]),
            max(self.observed) + timedelta(minutes=90),
        )
        self.assertIn(
            self.entity["value"],
            [entity["value"] for entity in captured["entities"]],
        )
        self.assertEqual(summary["sources_queried"], ["waf", "ndr"])
        plan = self._plan_event()
        self.assertTrue(plan["used"])
        self.assertEqual(plan["sources"], ["waf", "ndr"])
        self.assertEqual(plan["window_minutes"], 90)

    def test_plan_falls_back_when_model_output_is_invalid(self) -> None:
        with mock.patch.object(
            llm, "chat", side_effect=self._chat(json.dumps({"sources": ["waf"]}))
        ):
            with mock.patch.object(
                investigator,
                "_collect_hits",
                return_value=([], 0, {"waf": {"ok": True, "hits": 0}}),
            ):
                summary = run_investigation(
                    core.connect(), self.case_id, "trace-plan-2", "service:investigator"
                )

        self.assertEqual(
            summary["sources_queried"], ["edr", "ndr", "identity", "waf"]
        )
        plan = self._plan_event()
        self.assertFalse(plan["used"])
        self.assertIn("error", plan)

    def test_plan_clamps_out_of_bounds_values(self) -> None:
        plan_text = _plan_json(["bogus", "waf"], window_minutes=1)
        captured: dict = {}

        def fake_collect(base_url, token, sources, window, entities, max_per_source):  # type: ignore[no-untyped-def]
            captured["sources"] = list(sources)
            captured["window"] = dict(window)
            return [], 0, {"waf": {"ok": True, "hits": 0}}

        with mock.patch.object(llm, "chat", side_effect=self._chat(plan_text)):
            with mock.patch.object(investigator, "_collect_hits", fake_collect):
                run_investigation(
                    core.connect(), self.case_id, "trace-plan-3", "service:investigator"
                )

        self.assertEqual(captured["sources"], ["waf"])
        self.assertEqual(
            parse_iso(captured["window"]["from"]),
            min(self.observed) - timedelta(minutes=5),
        )
        self.assertEqual(
            parse_iso(captured["window"]["to"]),
            max(self.observed) + timedelta(minutes=5),
        )
        plan = self._plan_event()
        self.assertTrue(plan["used"])
        self.assertEqual(plan["window_minutes"], 5)

    def test_simulated_mode_skips_model_planning(self) -> None:
        with mock.patch.object(llm, "chat") as chat_mock:
            with mock.patch.object(
                investigator,
                "_collect_hits",
                return_value=([], 0, {"waf": {"ok": True, "hits": 0}}),
            ):
                summary = run_investigation(
                    core.connect(),
                    self.case_id,
                    "trace-plan-4",
                    "service:investigator",
                    analysis_mode="simulated",
                )
        chat_mock.assert_not_called()
        self.assertFalse(summary["llm_analysis"]["used"])
        plan = self._plan_event()
        self.assertFalse(plan["used"])


if __name__ == "__main__":
    unittest.main()
