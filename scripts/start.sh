#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

HOST="${SOC_HOST:-0.0.0.0}"
PORT="${SOC_PORT:-8080}"
DB_PATH="${SOC_DB_PATH:-$ROOT/var/soc.db}"
LOG_PATH="${SOC_LOG_PATH:-/tmp/soc-agent.log}"

export SOC_DB_PATH="$DB_PATH"
export SOC_AUTH_MODE="${SOC_AUTH_MODE:-password}"
export SOC_HUMAN_USERNAME="${SOC_HUMAN_USERNAME:-admin}"
export SOC_HUMAN_PASSWORD="${SOC_HUMAN_PASSWORD:-admin123}"
export SOC_SESSION_SECRET="${SOC_SESSION_SECRET:-soc-agent-local-secret}"

mkdir -p "$(dirname "$DB_PATH")"

if curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${PORT}/healthz"; then
  echo "soc-agent already running on port ${PORT}"
  exit 0
fi

if command -v uvicorn >/dev/null 2>&1; then
  RUNNER=(uvicorn)
else
  RUNNER=(python3 -m uvicorn)
fi

nohup "${RUNNER[@]}" soc_agent.main:app --host "$HOST" --port "$PORT" \
  > "$LOG_PATH" 2>&1 &

for _ in $(seq 1 20); do
  if curl -sf -o /dev/null --max-time 1 "http://127.0.0.1:${PORT}/healthz"; then
    echo "soc-agent started: http://127.0.0.1:${PORT}"
    echo "  login: ${SOC_HUMAN_USERNAME} / ${SOC_HUMAN_PASSWORD}"
    echo "  db:    ${DB_PATH}"
    echo "  log:   ${LOG_PATH}"
    exit 0
  fi
  sleep 1
done

echo "start failed, last log lines:" >&2
tail -20 "$LOG_PATH" >&2
exit 1
