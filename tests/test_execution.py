"""Execution actuator contract tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from soc_agent.config import load_settings
from soc_agent.execution import (
    ActuationRequest,
    ExecutionConfigError,
    HttpGatewayActuator,
    UnconfiguredActuator,
    build_actuator,
)


class _GatewayHandler(BaseHTTPRequestHandler):
    requests: list[dict] = []

    def log_message(self, format: str, *args) -> None:
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._send(200, {"status": "ok"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.__class__.requests.append(
            {
                "path": self.path,
                "headers": dict(self.headers),
                "body": json.loads(body or b"{}"),
            }
        )
        if self.path == "/v1/actuate/rollback":
            self._send(200, {"ok": True, "external_id": "gw-rollback"})
        elif self.path == "/v1/actuate":
            self._send(
                200,
                {
                    "ok": True,
                    "external_id": "gw-1",
                    "details": {"rule": "block-203.0.113.10"},
                },
            )
        else:
            self._send(404, {"ok": False, "error": "not found"})


class _FailingHandler(_GatewayHandler):
    def do_POST(self) -> None:
        self._send(500, {"ok": False, "error": "gateway down"})


class ExecutionTest(unittest.TestCase):
    def setUp(self) -> None:
        _GatewayHandler.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _GatewayHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.request = ActuationRequest(
            action_id="act-1",
            action_type="block_ip",
            target={"type": "ip", "value": "203.0.113.10"},
            case_id="case-1",
            trace_id="trace-1",
            ttl_seconds=900,
            idempotency_key="idem-12345678",
        )

    def test_unconfigured_actuator_fails_explicitly(self) -> None:
        actuator = UnconfiguredActuator()
        result = actuator.apply(self.request)
        self.assertFalse(result.ok)
        self.assertEqual(result.mode, "unconfigured")
        self.assertEqual(result.error, "execution_gateway_not_configured")
        self.assertFalse(actuator.rollback(self.request).ok)
        self.assertEqual(actuator.health()["status"], "error")
        self.assertFalse(actuator.supports("block_ip"))

    def test_gateway_sends_signed_idempotent_request(self) -> None:
        actuator = HttpGatewayActuator(
            self.base_url,
            token="gateway-token",
            hmac_secret="hmac-secret",
        )
        result = actuator.apply(self.request)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.external_id, "gw-1")
        self.assertEqual(result.details["rule"], "block-203.0.113.10")

        recorded = _GatewayHandler.requests[0]
        headers = {
            key.lower(): value for key, value in recorded["headers"].items()
        }
        self.assertEqual(recorded["path"], "/v1/actuate")
        self.assertEqual(headers["authorization"], "Bearer gateway-token")
        self.assertEqual(headers["idempotency-key"], "idem-12345678")
        expected = hmac.new(
            b"hmac-secret",
            json.dumps(
                recorded["body"], ensure_ascii=False, sort_keys=True
            ).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(headers["x-soc-signature"], f"sha256={expected}")
        self.assertEqual(recorded["body"]["target"]["value"], "203.0.113.10")

    def test_gateway_rollback_and_health(self) -> None:
        actuator = HttpGatewayActuator(self.base_url)
        self.assertTrue(actuator.rollback(self.request).ok)
        self.assertEqual(_GatewayHandler.requests[0]["path"], "/v1/actuate/rollback")
        self.assertEqual(actuator.health()["status"], "ok")

    def test_gateway_failure_is_returned_not_raised(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _FailingHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        actuator = HttpGatewayActuator(
            f"http://127.0.0.1:{server.server_address[1]}"
        )
        result = actuator.apply(self.request)
        self.assertFalse(result.ok)
        self.assertIn("http_500", result.error or "")

    def test_factory_returns_unconfigured_without_gateway_url(self) -> None:
        settings = replace(
            load_settings(), execution_mode="gateway", execution_gateway_url=""
        )
        actuator = build_actuator(settings)
        self.assertIsInstance(actuator, UnconfiguredActuator)
        self.assertFalse(actuator.apply(self.request).ok)

    def test_factory_rejects_simulated_mode(self) -> None:
        settings = replace(load_settings(), execution_mode="simulated")
        with self.assertRaises(ExecutionConfigError):
            build_actuator(settings)


if __name__ == "__main__":
    unittest.main()
