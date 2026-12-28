#!/usr/bin/env bash
set -euo pipefail

PORT="${SOC_PORT:-8080}"

if curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${PORT}/healthz"; then
  pkill -f "uvicorn soc_agent.main:app" || true
  sleep 1
  if curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${PORT}/healthz"; then
    pkill -9 -f "uvicorn soc_agent.main:app" || true
    sleep 1
  fi
  echo "soc-agent stopped"
else
  echo "soc-agent not running on port ${PORT}"
fi
