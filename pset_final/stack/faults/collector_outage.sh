#!/usr/bin/env bash
# Fault 3 for R7: stop the Collector for 90 seconds during an incident, then bring it back.
# Your platform must stay up in a labelled degraded mode and catch up without double-counting.
set -euo pipefail
cd "$(dirname "$0")/.."
SECONDS_DOWN="${1:-90}"
echo "stopping otel-collector for ${SECONDS_DOWN}s"
docker compose -f docker-compose.yml stop otel-collector
sleep "$SECONDS_DOWN"
docker compose -f docker-compose.yml start otel-collector
echo "otel-collector is back"
