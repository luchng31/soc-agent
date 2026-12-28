"""Tests for the DB-persisted runtime switches behind 系统设置."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

AGENT_AVAILABLE = importlib.util.find_spec("pydantic") is not None

if AGENT_AVAILABLE:
    from dataclasses import replace

    from fastapi.testclient import TestClient

    from soc_agent import core
    from soc_agent.config import load_settings
    from soc_agent.main import create_app
    from soc_agent.system_settings import get_system_settings, save_system_settings


@unittest.skipUnless(AGENT_AVAILABLE, "pydantic is required")
class SystemSettingsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "settings.db"
        core.init_full_db(self.db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.settings = replace(
            load_settings(),
            db_url="",
            db_path=str(self.db_path),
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
        )
        self.client = TestClient(create_app(self.settings))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def tearDown(self) -> None:
        self.conn.close()
        self.client.close()
        self.tmp.cleanup()

    def test_defaults_from_env_when_unset(self) -> None:
        current = get_system_settings(self.conn, self.settings)
        self.assertEqual(current["auto_investigation"], bool(self.settings.auto_investigation))
        self.assertFalse(current["agent_auto_run"])
        self.assertEqual(current["firewall_mode"], "iptables")

    def test_round_trip_persists(self) -> None:
        saved = save_system_settings(
            self.conn,
            self.settings,
            {"agent_auto_run": True, "auto_daily_limit": 5, "firewall_mode": "dry-run"},
            "user:admin",
        )
        self.assertTrue(saved["agent_auto_run"])
        self.assertEqual(saved["auto_daily_limit"], 5)
        self.assertEqual(saved["firewall_mode"], "dry-run")
        self.assertEqual(saved["updated_by"], "user:admin")
        again = get_system_settings(self.conn, self.settings)
        self.assertTrue(again["agent_auto_run"])

    def test_invalid_patch_rejected(self) -> None:
        with self.assertRaises(ValueError):
            save_system_settings(self.conn, self.settings, {"firewall_mode": "bogus"}, "user:admin")
        with self.assertRaises(ValueError):
            save_system_settings(self.conn, self.settings, {"unknown": 1}, "user:admin")

    def test_http_round_trip_and_admin_only_save(self) -> None:
        # No session yet: reads need identity; the test client has none.
        response = self.client.get("/v1/admin/settings")
        self.assertIn(response.status_code, (401, 403))

        analyst = {"Authorization": "Bearer bare-analyst-alpha7"}
        approver = {"Authorization": "Bearer bare-approver-beta3"}
        admin = {"Authorization": "Bearer bare-admin-gamma9"}
        read_denied = self.client.get("/v1/admin/settings", headers=analyst)
        self.assertIn(read_denied.status_code, (401, 403))
        read = self.client.get("/v1/admin/settings", headers=admin)
        self.assertEqual(read.status_code, 200, read.text)
        self.assertFalse(read.json()["agent_auto_run"])

        denied = self.client.post(
            "/v1/admin/settings", headers=analyst, json={"agent_auto_run": True}
        )
        self.assertIn(denied.status_code, (401, 403))
        self.assertIn(
            self.client.get("/v1/llm/config", headers=approver).status_code,
            (401, 403),
        )

        saved = self.client.post(
            "/v1/admin/settings",
            headers=admin,
            json={"agent_auto_run": True, "firewall_mode": "dry-run"},
        )
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertTrue(saved.json()["agent_auto_run"])
        self.assertEqual(saved.json()["firewall_mode"], "dry-run")

    def test_ingest_does_not_auto_run_agent_by_default(self) -> None:
        from unittest import mock

        analyst = {"Authorization": "Bearer bare-analyst-alpha7"}
        alert_id = str(uuid.uuid4())
        payload = {
            "alert_id": alert_id,
            "source": "settings-test",
            "source_type": "edr",
            "rule_id": "100411",
            "title": "Settings default-off probe",
            "description": "probe",
            "severity": "high",
            "observed_at": "2026-12-12T10:00:00.000Z",
            "raw_ref": "test://settings/0",
            "dedup_key": f"settings-{alert_id}",
            "entities": [{"type": "host", "value": "ws-settings-00"}],
        }
        with mock.patch(
            "soc_agent.routers.cases.run_agent_case_job"
        ) as agent_job, mock.patch(
            "soc_agent.routers.cases.run_investigation_job"
        ) as inv_job:
            response = self.client.post("/v1/alerts", headers=analyst, json=payload)
            self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(agent_job.call_count, 0)
        self.assertEqual(inv_job.call_count, 0)

    def test_ingest_triggers_agent_when_enabled(self) -> None:
        from unittest import mock

        save_system_settings(
            self.conn, self.settings, {"agent_auto_run": True}, "user:admin"
        )
        analyst = {"Authorization": "Bearer bare-analyst-alpha7"}
        alert_id = str(uuid.uuid4())
        payload = {
            "alert_id": alert_id,
            "source": "settings-test",
            "source_type": "edr",
            "rule_id": "100411",
            "title": "Settings auto-run probe",
            "description": "probe",
            "severity": "high",
            "observed_at": "2026-12-12T10:00:00.000Z",
            "raw_ref": "test://settings/1",
            "dedup_key": f"settings-{alert_id}",
            "entities": [{"type": "host", "value": "ws-settings-01"}],
        }
        with mock.patch(
            "soc_agent.routers.cases.run_agent_case_job"
        ) as agent_job, mock.patch(
            "soc_agent.routers.cases.run_investigation_job"
        ) as inv_job:
            response = self.client.post(
                "/v1/alerts", headers=analyst, json=payload
            )
            self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(agent_job.call_count, 1)
        self.assertEqual(inv_job.call_count, 0)
        body = response.json()
        self.assertIn("case_id", body)

    def test_ingest_schedules_investigation_when_auto_enabled(self) -> None:
        from unittest import mock

        save_system_settings(
            self.conn, self.settings, {"auto_investigation": True}, "user:admin"
        )
        analyst = {"Authorization": "Bearer bare-analyst-alpha7"}
        alert_id = str(uuid.uuid4())
        payload = {
            "alert_id": alert_id,
            "source": "settings-test",
            "source_type": "edr",
            "rule_id": "100411",
            "title": "Settings auto-investigate probe",
            "description": "probe",
            "severity": "high",
            "observed_at": "2026-12-12T10:00:00.000Z",
            "raw_ref": "test://settings/2",
            "dedup_key": f"settings-{alert_id}",
            "entities": [{"type": "host", "value": "ws-settings-02"}],
        }
        if not self.settings.loghub_url:
            self.skipTest("loghub_url not configured in test env")
        with mock.patch(
            "soc_agent.routers.cases.run_investigation_job"
        ) as inv_job:
            response = self.client.post(
                "/v1/alerts", headers=analyst, json=payload
            )
            self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(inv_job.call_count, 1)
