"""Real-HTTP test harness backed by the FastAPI app (uvicorn in a thread).

Replaces the former stdlib LocalHandler test servers: tests keep using
urllib against a real socket, but the served application is now
``soc_agent.main:create_app`` with a static-token, SQLite-only settings
profile pointing at the test's temporary database.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import replace
from pathlib import Path

# Localhost test traffic must never go through a corporate/system proxy.
for _key in ("NO_PROXY", "no_proxy"):
    _value = os.environ.get(_key, "")
    if "127.0.0.1" not in _value:
        os.environ[_key] = (_value + ",127.0.0.1,localhost").lstrip(",")

ANALYST_TOKEN = os.environ.get("SOC_ANALYST_TOKEN") or "bare-analyst-alpha7"
APPROVER_TOKEN = os.environ.get("SOC_APPROVER_TOKEN") or "bare-approver-beta3"


class FastApiTestServer:
    """Serve the FastAPI app on an ephemeral localhost port."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        self.base = ""
        self.app = None
        self._server = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "FastApiTestServer":
        import uvicorn

        from soc_agent.config import load_settings
        from soc_agent.main import create_app

        settings = replace(
            load_settings(),
            db_url="",
            db_path=self.db_path,
            auth_mode="static",
            analyst_token=ANALYST_TOKEN,
            approver_token=APPROVER_TOKEN,
            admin_token="bare-admin-gamma9",
            service_token="bare-service-delta4",
            execution_mode="gateway",
            execution_gateway_url="",
            neo4j_enabled=False,
            redis_enabled=False,
            minio_enabled=False,
            opa_enabled=False,
            seed_demo=False,
            auto_investigation=False,
            cors_origins=(),
        )
        self.app = create_app(settings)
        config = uvicorn.Config(
            self.app, host="127.0.0.1", port=0, log_level="warning"
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self._server.started and self._server.servers:
                socks = self._server.servers[0].sockets
                if socks:
                    port = socks[0].getsockname()[1]
                    self.base = f"http://127.0.0.1:{port}"
                    return self
            time.sleep(0.02)
        raise RuntimeError("FastAPI test server did not start")

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._server = None
        self._thread = None
