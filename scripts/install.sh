#!/usr/bin/env bash
set -euo pipefail

# Install the Agy Connector native agy CLI plugin and start the local loopback broker.
# Usage:
#   ./scripts/install.sh           # copy plugin into ~/.gemini/config/plugins/agy-connector
#   ./scripts/install.sh --link    # symlink plugin for live local development

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_SRC="$REPO_ROOT/agy-plugin"
PLUGIN_DST="${AGY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/agy-connector"
BIN_DIR="${AGY_BIN_DIR:-$HOME/.local/bin}"
STATE_DIR="${AGY_CONNECTOR_HOME:-$HOME/.gemini/agy-connector}"
PORT="${AGY_CONNECTOR_PORT:-8769}"
LINK_MODE=0

for arg in "$@"; do
  case "$arg" in
    --link) LINK_MODE=1 ;;
    -h|--help)
      echo "Usage: $0 [--link]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 (3.10+) is required." >&2
  exit 1
fi

python3 -c 'import sys; assert sys.version_info >= (3, 10), f"Python 3.10+ required, found {sys.version}"'

mkdir -p "$(dirname "$PLUGIN_DST")" "$BIN_DIR" "$STATE_DIR"
chmod 700 "$STATE_DIR"

# Stop any previously managed broker before replacing plugin code.
if [ -f "$PLUGIN_SRC/connector/cli.py" ]; then
  AGY_CONNECTOR_HOME="$STATE_DIR" AGY_CONNECTOR_PORT="$PORT" \
    python3 "$PLUGIN_SRC/connector/cli.py" broker stop >/dev/null 2>&1 || true
fi

if [ "$LINK_MODE" -eq 1 ]; then
  rm -rf "$PLUGIN_DST"
  ln -s "$PLUGIN_SRC" "$PLUGIN_DST"
  echo "Linked plugin: $PLUGIN_DST -> $PLUGIN_SRC"
else
  TMP_DST="${PLUGIN_DST}.staging.$$"
  rm -rf "$TMP_DST"
  cp -R "$PLUGIN_SRC" "$TMP_DST"
  find "$TMP_DST" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
  chmod +x \
    "$TMP_DST/connector/broker.py" \
    "$TMP_DST/connector/mcp_server.py" \
    "$TMP_DST/connector/cli.py" \
    "$TMP_DST/hooks/scope_bind.py"
  rm -rf "$PLUGIN_DST"
  mv "$TMP_DST" "$PLUGIN_DST"
  echo "Installed plugin: $PLUGIN_DST"
fi

# Install convenience CLI wrapper into ~/.local/bin/agy-connector
cat > "$BIN_DIR/agy-connector" <<EOF
#!/usr/bin/env bash
exec python3 "$PLUGIN_DST/connector/cli.py" "\$@"
EOF
chmod +x "$BIN_DIR/agy-connector"

if command -v agy >/dev/null 2>&1; then
  agy plugin validate --strict "$PLUGIN_DST" >/dev/null
  echo "Validated plugin with agy plugin validate --strict"
fi

PAIRING_CODE="$(AGY_CONNECTOR_HOME="$STATE_DIR" python3 "$PLUGIN_DST/connector/cli.py" pairing-code)"
AGY_CONNECTOR_HOME="$STATE_DIR" AGY_CONNECTOR_PORT="$PORT" \
  python3 "$PLUGIN_DST/connector/cli.py" broker start

echo ""
echo "================================================================"
echo "Agy Connector installed and local broker is running"
echo "================================================================"
echo "Broker URL:    ws://127.0.0.1:${PORT}"
echo "Pairing code:  ${PAIRING_CODE}"
echo ""
echo "Next steps:"
echo "  1. Open chrome://extensions in Chrome and enable Developer mode."
echo "  2. Click 'Load unpacked' and select:"
echo "       ${REPO_ROOT}/extension"
echo "  3. Click the Agy Connector toolbar icon (or press Ctrl+Shift+A / Cmd+Shift+A)."
echo "  4. Open Settings (⚙), paste the pairing code above, and click 'Save & Pair'."
echo "  5. Restart any running 'agy' terminal session so it loads the new plugin."
echo "================================================================"
