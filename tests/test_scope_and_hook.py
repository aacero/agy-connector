"""Unit tests for HMAC scope tokens and the PreToolUse hook."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest

PLUGIN_DIR = Path(__file__).resolve().parent.parent / "agy-plugin"
sys.path.insert(0, str(PLUGIN_DIR))

from connector import scope_token
from hooks import scope_bind


class ScopeTokenAndHookTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_secret_creation_and_permissions(self) -> None:
        secret = scope_token.load_or_create_secret(self.root)
        self.assertFalse(scope_token.is_weak_secret(secret))
        self.assertEqual(scope_token.load_or_create_secret(self.root), secret)
        mode = stat.S_IMODE(os.stat(scope_token.credentials_path(self.root)).st_mode)
        self.assertEqual(mode, 0o600)

    def test_mint_verify_and_replay_protection(self) -> None:
        secret = scope_token.load_or_create_secret(self.root)
        consumed: dict[str, float] = {}
        tok = scope_token.mint_scope_token(secret, "conv-1234", "bridge_open")

        # Valid once
        conv = scope_token.verify_scope_token(secret, tok, "bridge_open", consumed_nonces=consumed)
        self.assertEqual(conv, "conv-1234")

        # Replay rejected
        with self.assertRaisesRegex(ValueError, "replay"):
            scope_token.verify_scope_token(secret, tok, "bridge_open", consumed_nonces=consumed)

        # Wrong tool name rejected
        tok2 = scope_token.mint_scope_token(secret, "conv-1234", "bridge_open")
        with self.assertRaisesRegex(ValueError, "signature"):
            scope_token.verify_scope_token(secret, tok2, "bridge_click", consumed_nonces=consumed)

        # Wrong secret rejected
        with self.assertRaisesRegex(ValueError, "signature"):
            scope_token.verify_scope_token("wrong-secret-0123456789", tok2, "bridge_open")

        # Expired token rejected
        old = scope_token.mint_scope_token(secret, "conv-1234", "bridge_open", now=int(time.time()) - 999)
        with self.assertRaisesRegex(ValueError, "expired"):
            scope_token.verify_scope_token(secret, old, "bridge_open")

    def test_hook_injects_scope_for_eager_tool(self) -> None:
        payload = {
            "conversationId": "00000000-0000-4000-8000-000000000001",
            "toolCall": {
                "id": "call_1",
                "name": "mcp_agy-connector_chrome_bridge_snapshot",
                "args": {"max_chars": 5000},
            },
        }
        out = scope_bind.process_hook_payload(payload, root=self.root)
        self.assertEqual(out["decision"], "allow")
        token = out["overwrite"]["_agy_scope"]
        secret = scope_token.load_secret(self.root)
        self.assertIsNotNone(secret)
        conv = scope_token.verify_scope_token(secret, token, "bridge_snapshot")
        self.assertEqual(conv, "00000000-0000-4000-8000-000000000001")

    def test_hook_injects_scope_for_lazy_call_mcp_tool(self) -> None:
        payload = {
            "conversationId": "conv-lazy-99",
            "toolCall": {
                "id": "call_2",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "agy-connector_chrome",
                    "ToolName": "bridge_click",
                    "Arguments": {"ref": "ref_7"},
                },
            },
        }
        out = scope_bind.process_hook_payload(payload, root=self.root)
        self.assertEqual(out["decision"], "allow")
        updated_args = out["overwrite"]["Arguments"]
        self.assertEqual(updated_args["ref"], "ref_7")
        secret = scope_token.load_secret(self.root)
        conv = scope_token.verify_scope_token(secret, updated_args["_agy_scope"], "bridge_click")
        self.assertEqual(conv, "conv-lazy-99")

    def test_hook_ignores_unrelated_mcp_servers(self) -> None:
        payload = {
            "conversationId": "conv-other",
            "toolCall": {
                "id": "call_3",
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "blunderbase",
                    "ToolName": "get_stats",
                    "Arguments": {},
                },
            },
        }
        out = scope_bind.process_hook_payload(payload, root=self.root)
        self.assertEqual(out, {"decision": "allow"})

    def test_hook_denies_when_conversation_id_missing(self) -> None:
        payload = {
            "toolCall": {
                "id": "call_4",
                "name": "mcp_agy-connector_chrome_bridge_open",
                "args": {"url": "https://example.com"},
            },
        }
        out = scope_bind.process_hook_payload(payload, root=self.root)
        self.assertEqual(out["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
