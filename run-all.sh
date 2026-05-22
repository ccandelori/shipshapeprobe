#!/usr/bin/env bash
# run-all.sh - one-command wrapper that boots Ship if needed, then runs probes.
#
# Behavior:
#   - If Ship's /health already responds, just delegate to ./run.sh and exit.
#   - Otherwise: `docker compose up -d postgres api` inside $SHIP_DIR, wait for
#     /health, run ./run.sh, then `docker compose down` (volumes preserved).
#
# Configuration:
#   SHIP_DIR        Path to the Ship checkout. Defaults to ../ship relative to
#                   this script's directory.
#   SHIP_HEALTH_URL Health endpoint to poll. Defaults to http://localhost:3000/health.
#   SHIP_BOOT_TIMEOUT_S Seconds to wait for /health after boot. Defaults to 240.
#
# Forwards all script arguments to ./run.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SHIP_DIR="${SHIP_DIR:-$SCRIPT_DIR/../ship}"
SHIP_HEALTH_URL="${SHIP_HEALTH_URL:-http://localhost:3000/health}"
SHIP_BOOT_TIMEOUT_S="${SHIP_BOOT_TIMEOUT_S:-240}"
SHIP_COMPOSE_FILE="docker-compose.local.yml"

ship_healthy() {
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$SHIP_HEALTH_URL" || true)"
  [ "$code" = "200" ]
}

# Fast path: Ship is already up. Don't touch anything we don't own.
if ship_healthy; then
  echo "[run-all] Ship already healthy at $SHIP_HEALTH_URL; running probes." >&2
  exec ./run.sh "$@"
fi

# Slow path: we need to boot Ship. Validate prerequisites first.
if [ ! -d "$SHIP_DIR" ]; then
  echo "[run-all] SHIP_DIR not found: $SHIP_DIR" >&2
  echo "[run-all] Set SHIP_DIR to your Ship checkout, e.g. SHIP_DIR=/path/to/ship $0" >&2
  exit 1
fi

if [ ! -f "$SHIP_DIR/$SHIP_COMPOSE_FILE" ]; then
  echo "[run-all] $SHIP_COMPOSE_FILE not found in $SHIP_DIR" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[run-all] docker CLI not on PATH" >&2
  exit 1
fi

OWNED_BY_WRAPPER=1

cleanup() {
  if [ "${OWNED_BY_WRAPPER:-0}" = "1" ]; then
    echo "[run-all] Tearing down Ship stack (volumes preserved)." >&2
    (cd "$SHIP_DIR" && docker compose -f "$SHIP_COMPOSE_FILE" down) >&2 || true
  fi
}
trap cleanup EXIT INT TERM

echo "[run-all] Booting Ship stack from $SHIP_DIR (postgres + api)..." >&2
(cd "$SHIP_DIR" && docker compose -f "$SHIP_COMPOSE_FILE" up -d postgres api) >&2

echo "[run-all] Waiting up to ${SHIP_BOOT_TIMEOUT_S}s for $SHIP_HEALTH_URL..." >&2
deadline=$(( $(date +%s) + SHIP_BOOT_TIMEOUT_S ))
until ship_healthy; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "[run-all] Ship did not become healthy within ${SHIP_BOOT_TIMEOUT_S}s." >&2
    echo "[run-all] Recent api logs:" >&2
    (cd "$SHIP_DIR" && docker compose -f "$SHIP_COMPOSE_FILE" logs --tail=50 api) >&2 || true
    exit 1
  fi
  sleep 3
done

echo "[run-all] Ship healthy. Running probes." >&2
./run.sh "$@"
