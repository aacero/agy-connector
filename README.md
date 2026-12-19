# Agy Connector

A port and adaptation of **[Corsen AI's Hermes Connector](https://github.com/CorsenAI/hermes-connector)** (MIT License) for **`agy` CLI** — combining a local-first Chrome Manifest V3 extension with a native `agy` plugin so each terminal conversation can control only the signed-in Chrome tabs you explicitly attach to it.

![Agy Connector driving a live scid-web Chrome tab from agy CLI](docs/agy-connector-scid-web.gif)

*Live 8-step walkthrough: `agy` CLI driving an explicitly attached [`scid-web`](https://github.com/whelanh/scidCommunity) Chrome tab — querying a 13.5M-game Opening Tree, filtering Sicilian Najdorf games, running native Stockfish 19 3PV analysis, and stepping through spoiler-free Quiz mode drills.*

## How it works

```text
agy CLI conversation (terminal)
  ├─ PreToolUse hook (hooks/scope_bind.py)
  │    mints single-use HMAC scope token bound to exact conversationId + tool
  └─ MCP stdio server (connector/mcp_server.py)
       verifies scope token -> sends action over loopback WebSocket
         ↓
Local multiplexed broker (127.0.0.1:8769, pure Python stdlib)
  ├─ mutual role-bound HMAC-SHA256 authentication (browser vs agent)
  ├─ exact (profileId, conversationId) -> Chrome profile routing
  └─ read-only agy conversation discovery (conversation_summaries.db)
         ↓
Chrome MV3 extension (extension/)
  ├─ companion-only side panel (conversation picker + explicit tab attachment)
  ├─ fail-closed per-conversation tab scope (no active-tab fallback)
  └─ isolated-world page actions, URL/password redaction, optional CDP trusted input
```

## Key properties

- **Zero external runtime dependencies**: pure Python 3.10+ stdlib (RFC 6455 WebSocket server/client, MCP JSON-RPC 2.0 stdio server, SQLite read-only session reader) + vanilla ES-module Chrome MV3 extension.
- **Exact `conversationId` isolation**: a `PreToolUse` hook intercepts every `agy-connector` MCP tool call (both eager `mcp_agy-connector_*` and lazy `call_mcp_tool`), mints a single-use, time-bounded HMAC-SHA256 token tied to `(conversationId, toolName)` using a dedicated local-only `scopeSecret` (separate from Chrome's pairing code), and injects it via `overwrite`. The MCP server fails closed if the token is missing, forged, expired, or replayed.
- **Works with `agy --sandbox`**: browser actions go through MCP rather than `run_command`.
- **Fail-closed redacted screenshots**: `bridge_screenshot` masks password/payment/OTP inputs and embedded frames (`iframe`/`embed`/`object`) onto an `OffscreenCanvas` before returning a native MCP `image/png` block, failing closed if redaction geometry cannot be verified.
- **Explicit session-only tab boundary**: a tab is invisible and unreachable until you attach it to a specific `agy` conversation in the Chrome side panel. Bindings live in `chrome.storage.session` only (automatically cleared on browser restart to prevent `tabId` reuse collisions), and concurrent `agy` terminals stay isolated.
- **Defense-in-depth local security**: loopback-only broker (`127.0.0.1:8769`) with auth rate-limiting, `chrome-extension://` Origin enforcement, mutual HMAC pairing (pairing code never sent over the wire), nonce-delimited untrusted-content framing on browser outputs, password-manager domain blocklist, sensitive-field action blocking, one-click Pause/Kill switch + 30 actions/min circuit breaker, optional same-origin navigation lock, and `chrome.debugger` off by default.

## Quick start (Linux / macOS)

### 1. Install the `agy` plugin and start the local broker

```bash
./scripts/install.sh
# Or for live development (symlinks ~/.gemini/config/plugins/agy-connector):
./scripts/install.sh --link
```

The installer:
- deploys `agy-plugin/` to `~/.gemini/config/plugins/agy-connector` (and validates it with `agy plugin validate --strict`),
- installs the `agy-connector` CLI helper to `~/.local/bin/agy-connector`,
- creates `~/.gemini/agy-connector/credentials.json` (mode `0600`, preserving any existing pairing code),
- starts the detached loopback broker on `ws://127.0.0.1:8769`, and
- prints your private pairing code.

### 2. Load the Chrome extension

1. Open `chrome://extensions` in Chrome (or Chromium) and turn on **Developer mode**.
2. Click **Load unpacked** and select this repository's `extension/` directory.
3. Click the **Agy Connector** toolbar icon (or press `Ctrl+Shift+A` / `Cmd+Shift+A`) to open the side panel.
4. Click **⚙** (Settings), paste the pairing code printed by `install.sh`, and click **Save & Pair**.

### 3. Attach a tab and use `agy`

1. Start (or restart) `agy` in your terminal so it loads the newly installed plugin.
2. In the Chrome side panel, select your `agy` conversation and click **Attach current** (or **Choose tabs**).
3. Ask `agy` in your terminal to inspect or interact with the attached tab, e.g.:
   - *"Check `bridge_status`, take a snapshot of my attached tab, and summarize the open issues."*
   - *"Take a screenshot of my attached tab and check why the sidebar is overlapping."*

## MCP tools exposed to `agy`

| Tool | Description |
| --- | --- |
| `bridge_status` | Check broker link, connected Chrome profiles, and attached tabs for this conversation |
| `bridge_open` | Navigate the active attached tab to an `http://` or `https://` URL |
| `bridge_snapshot` | Accessibility snapshot with `[ref_N]` handles (hidden DOM & sensitive inputs redacted) |
| `bridge_read` | Read visible page text with secret URL redaction |
| `bridge_click` | Click an element by `[ref_N]` |
| `bridge_type` | Type text into an editable field by `[ref_N]` (optional `submit: true`) |
| `bridge_screenshot` | Capture PNG screenshot of the active attached tab (returned as native MCP image) |
| `bridge_scroll` | Scroll `down`, `up`, `top`, `bottom`, or scroll a `[ref_N]` into view |
| `bridge_key` | Press a key or shortcut combo (`Enter`, `Escape`, `Control+a`, etc.) |
| `bridge_hover` | Hover over a `[ref_N]` element |
| `bridge_select` | Choose an option in a `<select>` by value or label |
| `bridge_drag` | Drag one `[ref_N]` element onto another |
| `bridge_find` | Search visible page text and scroll to first match |
| `bridge_nav` | Browser history: `back`, `forward`, `reload` |
| `bridge_tab` | Manage tabs inside this conversation's scope: `list`, `new`, `switch`, `close` |
| `bridge_wait` | Bounded wait (`0..15000` ms) |
| `bridge_current_url` | Get sanitized URL and title of the active attached tab |

## Companion CLI

```bash
agy-connector pairing-code     # Show current pairing code
agy-connector rotate-secret    # Rotate pairing code and restart broker
agy-connector status           # Inspect broker and connected Chrome profiles
agy-connector sessions         # List discovered agy conversations
agy-connector broker status    # Check detached broker status (start|stop|restart|status)
```

## Running tests

```bash
python3 tests/run_all.py           # Fast unit, integration, installer & plugin validation
python3 tests/run_all.py --e2e     # Full suite including live headless Chromium E2E
```

Or individually:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
node --test tests/*.test.mjs
python3 tests/e2e_chromium.py
```

## Uninstall

```bash
./scripts/uninstall.sh          # Keeps ~/.gemini/agy-connector/credentials.json
./scripts/uninstall.sh --purge  # Also deletes local credentials and broker state
```

## Credits & Upstream Attribution

**Agy Connector** is a port and adaptation of **[Hermes Connector](https://github.com/CorsenAI/hermes-connector)** by **[Corsen AI](https://corsen.ai/)** (MIT License, v0.2.4–v0.2.6):

- **Ported / adapted from Corsen AI's Hermes Connector:** the multiplexed loopback broker architecture, role-bound mutual HMAC challenge/response protocol, cross-browser ownership transfer (`binding_revoked`), companion session query pattern, the 17 `bridge_*` tool shapes, and the core Chrome MV3 extension security and DOM engine (`extension/src/page-actions.js`, `cdp.js`, `bindings.js`, and `background.js`).
- **Built new for `agy` CLI:** the native `agy` plugin bundle (`plugin.json`, `mcp_config.json`, `hooks.json`), `PreToolUse` single-use HMAC scope-token injection (`scope_bind.py` / `scope_token.py`), pure-stdlib MCP JSON-RPC 2.0 stdio server with native `image/png` screenshots (`mcp_server.py`), pure-stdlib RFC 6455 WebSocket transport (`ws_proto.py`) and zero-dependency broker/client rewrites (`broker.py`, `bridge_client.py`), read-only `agy` SQLite session discovery (`sessions.py`), the companion-only side panel UI (`sidepanel.*`), installers, and the stdlib-CDP headless Chromium E2E test suite.

Unofficial community project; not affiliated with or endorsed by Google or Corsen AI. Released under the [MIT License](LICENSE).
