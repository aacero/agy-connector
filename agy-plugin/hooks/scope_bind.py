#!/usr/bin/env python3
"""agy PreToolUse hook: binds every agy-connector MCP tool call to the exact conversationId.

Receives the hook event JSON on stdin. When the tool call targets agy-connector
(either as an eager `mcp_agy-connector_*` tool or via lazy `call_mcp_tool`),
mints a short-lived, single-use HMAC-SHA256 scope token using the local pairing
secret and injects it via `overwrite` so the MCP server can verify exact
conversation ownership without trusting model-supplied arguments.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any, Optional

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from connector import scope_token

BRIDGE_TOOLS = frozenset(
    {
        "bridge_status",
        "bridge_open",
        "bridge_snapshot",
        "bridge_read",
        "bridge_click",
        "bridge_type",
        "bridge_screenshot",
        "bridge_scroll",
        "bridge_key",
        "bridge_hover",
        "bridge_select",
        "bridge_drag",
        "bridge_find",
        "bridge_nav",
        "bridge_tab",
        "bridge_wait",
        "bridge_current_url",
    }
)


def _match_eager_tool(tool_name: str) -> Optional[str]:
    """Match e.g. 'mcp_agy-connector_chrome_bridge_open' -> 'bridge_open'."""
    if not tool_name.startswith("mcp_agy-connector_"):
        return None
    for candidate in BRIDGE_TOOLS:
        if tool_name.endswith("_" + candidate):
            return candidate
    return None


OUR_LAZY_SERVERS = frozenset({"agy-connector", "agy-connector_chrome"})


def _is_our_lazy_server(server_name: str) -> bool:
    return server_name.strip().lower() in OUR_LAZY_SERVERS


def process_hook_payload(payload: dict[str, Any], *, root: Optional[str | Path] = None) -> dict[str, Any]:
    """Compute the strict protojson PreToolUse response for *payload*."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {"decision": "allow"}

    call_name = str(tool_call.get("name") or "")
    call_args = tool_call.get("args")
    if not isinstance(call_args, dict):
        call_args = {}

    conv_id = str(payload.get("conversationId") or "").strip()

    # Case 1: eager MCP tool (`mcp_agy-connector_chrome_bridge_*`)
    eager_tool = _match_eager_tool(call_name)
    if eager_tool is not None:
        if not conv_id:
            return {"decision": "deny", "reason": "Agy Connector hook did not receive a conversationId."}
        secret = scope_token.load_or_create_scope_secret(root)
        token = scope_token.mint_scope_token(secret, conv_id, eager_tool)
        return {
            "decision": "allow",
            "overwrite": {"_agy_scope": token},
        }

    # Case 2: lazy MCP dispatcher (`call_mcp_tool`)
    if call_name == "call_mcp_tool":
        server_name = str(call_args.get("ServerName") or call_args.get("serverName") or "")
        inner_tool = str(call_args.get("ToolName") or call_args.get("toolName") or "")
        if not _is_our_lazy_server(server_name) or inner_tool not in BRIDGE_TOOLS:
            return {"decision": "allow"}
        if not conv_id:
            return {"decision": "deny", "reason": "Agy Connector hook did not receive a conversationId."}
        secret = scope_token.load_or_create_scope_secret(root)
        token = scope_token.mint_scope_token(secret, conv_id, inner_tool)

        args_key = "Arguments" if "Arguments" in call_args else ("arguments" if "arguments" in call_args else "Arguments")
        raw_inner = call_args.get(args_key)
        if isinstance(raw_inner, dict):
            updated_inner: Any = {**raw_inner, "_agy_scope": token}
        elif isinstance(raw_inner, str) and raw_inner.strip():
            try:
                parsed = json.loads(raw_inner)
                updated_inner = {**parsed, "_agy_scope": token} if isinstance(parsed, dict) else {"_agy_scope": token}
            except ValueError:
                updated_inner = {"_agy_scope": token}
        else:
            updated_inner = {"_agy_scope": token}

        return {
            "decision": "allow",
            "overwrite": {args_key: updated_inner},
        }

    return {"decision": "allow"}


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"decision": "allow"}))
        return 0
    try:
        payload = json.loads(raw)
    except ValueError:
        print(json.dumps({"decision": "deny", "reason": "Agy Connector hook received malformed JSON payload."}))
        return 0
    if not isinstance(payload, dict):
        print(json.dumps({"decision": "deny", "reason": "Agy Connector hook received non-object payload."}))
        return 0

    result = process_hook_payload(payload, root=os.environ.get("AGY_CONNECTOR_HOME"))
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
