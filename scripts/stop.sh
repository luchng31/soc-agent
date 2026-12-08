#!/usr/bin/env bash
set -euo pipefail

PORT="${SOC_PORT:-8080}"

if curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${PORT}/healthz"; then
  pkill -f "uvicorn app_w6.main:app" || true
  sleep 1
  if curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${PORT}/healthz"; then
    pkill -9 -f "uvicorn app_w6.main:app" || true
    sleep 1
  fi
  echo "SOC-Agent stopped"
else
  echo "SOC-Agent not running on port ${PORT}"
fi
