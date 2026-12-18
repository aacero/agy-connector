#!/usr/bin/env bash
set -euo pipefail

# Uninstall the Agy Connector agy CLI plugin and stop its managed broker.
# Usage: ./scripts/uninstall.sh [--purge]

PLUGIN_DST="${AGY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/agy-connector"
BIN_PATH="${AGY_BIN_DIR:-$HOME/.local/bin}/agy-connector"
STATE_DIR="${AGY_CONNECTOR_HOME:-$HOME/.gemini/agy-connector}"
PORT="${AGY_CONNECTOR_PORT:-8769}"
PURGE=0

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help)
      echo "Usage: $0 [--purge]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [ -f "$PLUGIN_DST/connector/cli.py" ]; then
  AGY_CONNECTOR_HOME="$STATE_DIR" AGY_CONNECTOR_PORT="$PORT" \
    python3 "$PLUGIN_DST/connector/cli.py" broker stop >/dev/null 2>&1 || true
fi

rm -rf "$PLUGIN_DST"
rm -f "$BIN_PATH"
echo "Removed plugin ($PLUGIN_DST) and CLI wrapper ($BIN_PATH)."

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$STATE_DIR"
  echo "Purged state directory ($STATE_DIR)."
else
  echo "Kept pairing credentials/state in $STATE_DIR (pass --purge to remove)."
fi
