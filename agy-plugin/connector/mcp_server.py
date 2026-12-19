#!/usr/bin/env python3
"""Pure-stdlib MCP JSON-RPC 2.0 stdio server for Agy Connector.

Exposes 17 session-scoped Chrome browser tools to agy CLI. Every browser action
requires a valid single-use HMAC scope token (`_agy_scope`) injected by the
plugin's PreToolUse hook, guaranteeing exact conversationId isolation even when
multiple agy conversations share one MCP server process.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import sys
from typing import Any, Optional

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from connector import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_PROFILE_ID, VERSION
from connector import bridge_client, scope_token

MCP_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}

SCOPE_PROP = {
    "_agy_scope": {
        "type": "string",
        "description": "Internal HMAC conversation scope token injected automatically by the PreToolUse hook. Never set manually.",
    }
}


def _tool_schema(
    name: str,
    description: str,
    properties: Optional[dict[str, Any]] = None,
    required: Optional[list[str]] = None,
) -> dict[str, Any]:
    props = dict(properties or {})
    props.update(SCOPE_PROP)
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": list(required or []),
        },
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    _tool_schema(
        "bridge_status",
        "Check Agy Connector's connection to your signed-in Chrome profile and inspect which tabs are explicitly attached to this agy conversation. Call this first before claiming you can see the user's browser.",
    ),
    _tool_schema(
        "bridge_open",
        "Navigate the active Chrome tab attached to this agy conversation to an http/https URL.",
        {"url": {"type": "string", "description": "Destination http:// or https:// URL"}},
        ["url"],
    ),
    _tool_schema(
        "bridge_snapshot",
        "Capture a compact accessibility snapshot of the visible page in this conversation's attached Chrome tab, returning stable [ref_N] handles for interactive elements.",
        {"max_chars": {"type": "integer", "description": "Maximum characters to return (default 20000, max 100000)"}},
    ),
    _tool_schema(
        "bridge_read",
        "Read visible text from the attached Chrome tab (hidden DOM text and credential URL params are excluded).",
        {"max_chars": {"type": "integer", "description": "Maximum characters to return (default 20000, max 100000)"}},
    ),
    _tool_schema(
        "bridge_click",
        "Click an element in the attached Chrome tab by its ref id from bridge_snapshot.",
        {"ref": {"type": "string", "description": "Element handle such as ref_12"}},
        ["ref"],
    ),
    _tool_schema(
        "bridge_type",
        "Type text into an editable field in the attached Chrome tab by its ref id.",
        {
            "ref": {"type": "string", "description": "Element handle such as ref_5"},
            "text": {"type": "string", "description": "Text to enter"},
            "submit": {"type": "boolean", "description": "Submit the form or press Enter afterwards"},
        },
        ["ref", "text"],
    ),
    _tool_schema(
        "bridge_screenshot",
        "Capture a PNG screenshot of the visible attached Chrome tab and return it as an image.",
    ),
    _tool_schema(
        "bridge_scroll",
        "Scroll the attached Chrome tab (down, up, top, bottom) or scroll a ref element into view.",
        {
            "direction": {"type": "string", "enum": ["down", "up", "top", "bottom"]},
            "pixels": {"type": "integer", "description": "Pixels to scroll for up/down (default 600)"},
            "ref": {"type": "string", "description": "Optional element ref to scroll into view"},
        },
    ),
    _tool_schema(
        "bridge_key",
        "Press a key or shortcut combo in the attached Chrome tab (e.g. 'Enter', 'Escape', 'Tab', 'ArrowDown', 'Control+a').",
        {
            "key": {"type": "string", "description": "Key name or modifier combo"},
            "ref": {"type": "string", "description": "Optional element ref to focus first"},
        },
        ["key"],
    ),
    _tool_schema(
        "bridge_hover",
        "Hover the pointer over an element by ref to reveal menus or tooltips.",
        {"ref": {"type": "string"}},
        ["ref"],
    ),
    _tool_schema(
        "bridge_select",
        "Select an option in a <select> dropdown by ref, matching by value or visible label.",
        {
            "ref": {"type": "string"},
            "value": {"type": "string"},
            "label": {"type": "string"},
        },
        ["ref"],
    ),
    _tool_schema(
        "bridge_drag",
        "Drag one element onto another using their snapshot ref ids.",
        {
            "from": {"type": "string", "description": "Source element ref"},
            "to": {"type": "string", "description": "Target element ref"},
        },
        ["from", "to"],
    ),
    _tool_schema(
        "bridge_find",
        "Find visible text on the current page, scroll to the first match, and report match count.",
        {"text": {"type": "string"}},
        ["text"],
    ),
    _tool_schema(
        "bridge_nav",
        "Navigate browser history in the attached Chrome tab: back, forward, or reload.",
        {"action": {"type": "string", "enum": ["back", "forward", "reload"]}},
        ["action"],
    ),
    _tool_schema(
        "bridge_tab",
        "Manage tabs within this conversation's attached scope: list, new (url), switch (index), or close (index).",
        {
            "action": {"type": "string", "enum": ["new", "list", "switch", "close"]},
            "url": {"type": "string", "description": "Optional http/https URL when action=new"},
            "index": {"type": "integer", "description": "0-based tab index within this scope for switch/close"},
        },
        ["action"],
    ),
    _tool_schema(
        "bridge_wait",
        "Wait for the page to settle (milliseconds, clamped to 0..15000).",
        {"ms": {"type": "integer", "description": "Milliseconds to wait (default 1000, max 15000)"}},
    ),
    _tool_schema(
        "bridge_current_url",
        "Get the sanitized URL and title of the active attached Chrome tab for this conversation.",
    ),
]

TOOL_NAMES = frozenset(tool["name"] for tool in TOOL_DEFINITIONS)


def _action_from_tool(name: str, args: dict[str, Any]) -> tuple[Optional[dict[str, Any]], float, Optional[str]]:
    if name == "bridge_open":
        return {"kind": "navigate", "url": args.get("url", "")}, 30.0, None
    if name == "bridge_snapshot":
        return {"kind": "snapshot", "maxChars": args.get("max_chars")}, 30.0, None
    if name == "bridge_read":
        return {"kind": "read_text", "maxChars": args.get("max_chars")}, 30.0, None
    if name == "bridge_click":
        return {"kind": "click", "ref": args.get("ref")}, 30.0, None
    if name == "bridge_type":
        return {
            "kind": "type",
            "ref": args.get("ref"),
            "text": args.get("text", ""),
            "submit": bool(args.get("submit")),
        }, 30.0, None
    if name == "bridge_screenshot":
        return {"kind": "screenshot"}, 20.0, None
    if name == "bridge_scroll":
        direction = str(args.get("direction") or "").lower()
        action: dict[str, Any] = {"kind": "scroll"}
        if direction in ("top", "bottom"):
            action["to"] = direction
        elif args.get("ref"):
            action["ref"] = args["ref"]
        else:
            px = args.get("pixels") or 600
            try:
                px_val = abs(int(px))
            except (TypeError, ValueError):
                px_val = 600
            action["dy"] = -px_val if direction == "up" else px_val
        return action, 30.0, None
    if name == "bridge_key":
        return {"kind": "key", "key": args.get("key", ""), "ref": args.get("ref")}, 30.0, None
    if name == "bridge_hover":
        return {"kind": "hover", "ref": args.get("ref")}, 30.0, None
    if name == "bridge_select":
        return {
            "kind": "select_option",
            "ref": args.get("ref"),
            "value": args.get("value"),
            "label": args.get("label"),
        }, 30.0, None
    if name == "bridge_drag":
        return {"kind": "drag", "from": args.get("from"), "to": args.get("to")}, 30.0, None
    if name == "bridge_find":
        return {"kind": "find", "text": args.get("text", "")}, 30.0, None
    if name == "bridge_nav":
        act = str(args.get("action") or "reload").lower()
        if act not in ("back", "forward", "reload"):
            return None, 30.0, "action must be back|forward|reload"
        return {"kind": act}, 30.0, None
    if name == "bridge_tab":
        act = str(args.get("action") or "list").lower()
        kinds = {"new": "new_tab", "list": "list_tabs", "switch": "switch_tab", "close": "close_tab"}
        if act not in kinds:
            return None, 30.0, "action must be new|list|switch|close"
        action = {"kind": kinds[act]}
        if act == "new":
            action["url"] = args.get("url") or "about:blank"
        if act in ("switch", "close") and args.get("index") is not None:
            action["index"] = args["index"]
        return action, 30.0, None
    if name == "bridge_wait":
        return {"kind": "wait", "ms": args.get("ms", 1000)}, 30.0, None
    if name == "bridge_current_url":
        return {"kind": "current_url"}, 30.0, None
    return None, 30.0, f"unknown tool: {name}"


class AgyConnectorMcpServer:
    """JSON-RPC 2.0 MCP server dispatching tool calls to BridgeClient."""

    def __init__(
        self,
        *,
        client: Optional[bridge_client.BridgeClient] = None,
        root: Optional[str | Path] = None,
        app_data_dir: Optional[str | Path] = None,
        host: str = DEFAULT_HOST,
        port: Optional[int] = None,
        auto_start_broker: bool = True,
    ) -> None:
        self.root = scope_token.connector_root(root)
        self.scope_secret = scope_token.load_or_create_scope_secret(self.root)
        self.consumed_nonces: dict[str, float] = {}
        self.client = client or bridge_client.BridgeClient(
            profile_id=DEFAULT_PROFILE_ID,
            root=self.root,
            app_data_dir=app_data_dir,
            host=host,
            port=port,
            auto_start_broker=auto_start_broker,
        )
        self._started = False

    def start(self) -> None:
        if not self._started:
            self.client.start(wait=4.0)
            self._started = True

    def stop(self) -> None:
        if self._started:
            self.client.stop(wait=2.0)
            self._started = False

    def _verify_scope(self, tool_name: str, args: dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
        # Reload local scope secret if credentials were rotated on disk since startup.
        latest = scope_token.load_scope_secret(self.root)
        if latest:
            self.scope_secret = latest
        raw_token = args.get("_agy_scope")
        if not raw_token:
            return None, (
                "missing conversation scope token; ensure the agy-connector plugin's "
                "PreToolUse hook (hooks.json) is enabled in agy"
            )
        try:
            conv_id = scope_token.verify_scope_token(
                self.scope_secret,
                str(raw_token),
                tool_name,
                consumed_nonces=self.consumed_nonces,
            )
            return conv_id, None
        except ValueError as exc:
            return None, f"invalid conversation scope token ({exc})"

    def call_tool(self, name: str, raw_args: Any) -> dict[str, Any]:
        args = dict(raw_args) if isinstance(raw_args, dict) else {}
        if name not in TOOL_NAMES:
            return {
                "isError": True,
                "content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"unknown tool: {name}"})}],
            }

        self.start()
        conv_id, scope_err = self._verify_scope(name, args)
        args.pop("_agy_scope", None)

        if name == "bridge_status":
            if conv_id is None:
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "ok": True,
                                    "bridge": {
                                        "connected": self.client.connected,
                                        "scopeVerified": False,
                                        "scopeWarning": scope_err,
                                    },
                                },
                                ensure_ascii=False,
                            ),
                        }
                    ]
                }
            status = self.client.refresh_status(session_id=conv_id)
            status["scopeVerified"] = True
            return {
                "content": [{"type": "text", "text": json.dumps({"ok": True, "bridge": status}, ensure_ascii=False)}]
            }

        if conv_id is None:
            return {
                "isError": True,
                "content": [
                    {"type": "text", "text": json.dumps({"ok": False, "error": scope_err}, ensure_ascii=False)}
                ],
            }

        action, timeout, err = _action_from_tool(name, args)
        if err or action is None:
            return {
                "isError": True,
                "content": [{"type": "text", "text": json.dumps({"ok": False, "error": err}, ensure_ascii=False)}],
            }

        result = self.client.request(action, session_id=conv_id, timeout=timeout)
        if result.get("ok") is not True:
            framed_err = scope_token.frame_untrusted_browser_data(
                f"{name}_error", json.dumps(result, ensure_ascii=False)
            )
            return {
                "isError": True,
                "content": [{"type": "text", "text": framed_err}],
            }

        # Special-case screenshots so agy receives a native MCP image content block + framed metadata!
        if name == "bridge_screenshot":
            data = result.get("data") or {}
            data_url = str(data.get("dataUrl") or "")
            prefix = "data:image/png;base64,"
            if data_url.startswith(prefix):
                b64 = data_url[len(prefix) :]
                meta = {
                    "ok": True,
                    "mimeType": "image/png",
                    "bytesApprox": (len(b64) * 3) // 4,
                    "redacted": bool(data.get("redacted")),
                }
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": scope_token.frame_untrusted_browser_data(
                                "bridge_screenshot_meta", json.dumps(meta, ensure_ascii=False)
                            ),
                        },
                        {"type": "image", "data": b64, "mimeType": "image/png"},
                    ]
                }

        framed = scope_token.frame_untrusted_browser_data(
            name, json.dumps(result, ensure_ascii=False)
        )
        return {
            "content": [{"type": "text", "text": framed}]
        }

    def handle_request(self, message: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}

        # Notifications have no id and must not receive a response.
        if msg_id is None:
            return None

        if method == "initialize":
            requested = str(params.get("protocolVersion") or MCP_PROTOCOL_VERSION)
            negotiated = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "agy-connector", "version": VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": self.call_tool(tool_name, tool_args),
            }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def run_stdio(self, stdin=None, stdout=None) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        try:
            for line in inp:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    message = json.loads(raw)
                except ValueError:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    }
                    out.write(json.dumps(resp) + "\n")
                    out.flush()
                    continue
                if not isinstance(message, dict):
                    continue
                resp = self.handle_request(message)
                if resp is not None:
                    out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    out.flush()
        finally:
            self.stop()
        return 0


def main() -> int:
    server = AgyConnectorMcpServer(
        root=os.environ.get("AGY_CONNECTOR_HOME"),
        app_data_dir=os.environ.get("AGY_APP_DATA_DIR") or os.environ.get("ANTIGRAVITY_APP_DATA_DIR"),
        port=int(os.environ.get("AGY_CONNECTOR_PORT", DEFAULT_PORT)),
    )

    def _on_signal(_signum, _frame):
        server.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    return server.run_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
