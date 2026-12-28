#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INCIDENT_DIR="${EXCYTIN_INCIDENT_DIR:-/tmp/excytin/data_anonymized/incidents/incident_38}"
SCENARIO="${RESPONSE_PILOT_SCENARIO:-${EXCYTIN_SCENARIO:-$ROOT/scenarios/excytin_38/scenario.json}}"

cd "$ROOT"
if [[ ! -f "$SCENARIO" ]]; then
  if [[ ! -d "$INCIDENT_DIR" ]]; then
    printf 'missing sample/response scenario: %s\n' "$SCENARIO" >&2
    printf 'set EXCYTIN_INCIDENT_DIR or RESPONSE_PILOT_SCENARIO\n' >&2
    exit 1
  fi
  python3 -m adapters.excytin --incident-dir "$INCIDENT_DIR" --out "$SCENARIO"
fi

exec python3 -m soc_agent.response_pilot --scenario "$SCENARIO" "$@"
