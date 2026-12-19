"""Integration tests for ConnectorBroker, BridgeClient, PreToolUse hook, and MCP server."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest

PLUGIN_DIR = Path(__file__).resolve().parent.parent / "agy-plugin"
sys.path.insert(0, str(PLUGIN_DIR))

from connector import DEFAULT_PROFILE_ID, PROTOCOL_VERSION, VERSION
from connector import bridge_client, broker, mcp_server, scope_token, ws_proto
from hooks import scope_bind


def _unwrap_framed_json(text: str) -> dict:
    lines = text.splitlines()
    assert lines[0].startswith("[BEGIN UNTRUSTED BROWSER DATA ("), f"missing start frame: {lines[0]!r}"
    assert lines[-1].startswith("[END UNTRUSTED BROWSER DATA nonce="), f"missing end frame: {lines[-1]!r}"
    return json.loads("\n".join(lines[1:-1]))


class FakeBrowser:
    """Simulated Chrome extension speaking the exact broker WebSocket protocol."""

    def __init__(self, port: int, secret: str, browser_id: str, browser_name: str) -> None:
        self.port = port
        self.secret = secret
        self.browser_id = browser_id
        self.browser_name = browser_name
        self.conn: ws_proto.WebSocketConnection | None = None
        self.received_actions: list[dict] = []
        self.revocations: list[dict] = []
        self.query_results: dict[str, dict] = {}
        self.action_handler = None
        self._task: asyncio.Task | None = None
        self._query_events: dict[str, asyncio.Event] = {}

    async def connect(self, origin: str | None = None) -> dict:
        ext_origin = origin if origin is not None else ("chrome-extension://" + "b" * 32)
        conn = await ws_proto.connect_websocket("127.0.0.1", self.port, origin=ext_origin)
        challenge = json.loads(await conn.recv_text(timeout=3.0))
        assert challenge["type"] == "challenge"
        nonce = "1122334455667788"
        proof = scope_token.hmac_hex(self.secret, f"browser:{self.browser_id}:{challenge['nonce']}")
        await conn.send_text(
            json.dumps(
                {
                    "type": "hello",
                    "role": "browser",
                    "browserId": self.browser_id,
                    "browserName": self.browser_name,
                    "extVersion": VERSION,
                    "protocol": PROTOCOL_VERSION,
                    "nonce": nonce,
                    "proof": proof,
                }
            )
        )
        reply = json.loads(await conn.recv_text(timeout=3.0))
        if reply.get("type") == "paired":
            self.conn = conn
            self._task = asyncio.create_task(self._loop())
        else:
            await conn.close()
        return reply

    async def _loop(self) -> None:
        assert self.conn is not None
        while True:
            try:
                msg = json.loads(await self.conn.recv_text())
            except Exception:
                break
            t = msg.get("type")
            if t == "action":
                self.received_actions.append(msg)
                if self.action_handler:
                    resp = self.action_handler(msg)
                else:
                    resp = {"ok": True, "data": {"browser": self.browser_id, "tabId": msg["targetTabId"]}}
                await self.conn.send_text(
                    json.dumps({"type": "action_result", "id": msg["id"], **resp})
                )
            elif t == "binding_revoked":
                self.revocations.append(msg)
            elif t == "browser_query_result":
                qid = msg.get("id", "")
                self.query_results[qid] = msg
                ev = self._query_events.get(qid)
                if ev:
                    ev.set()

    async def attach(self, session_id: str, tab_id: int) -> None:
        assert self.conn is not None
        await self.conn.send_text(
            json.dumps(
                {
                    "type": "binding_update",
                    "profileId": DEFAULT_PROFILE_ID,
                    "sessionId": session_id,
                    "tabIds": [tab_id],
                    "activeTabId": tab_id,
                }
            )
        )
        await asyncio.sleep(0.05)

    async def sync(self, bindings: list[dict]) -> None:
        assert self.conn is not None
        await self.conn.send_text(json.dumps({"type": "binding_sync", "bindings": bindings}))
        await asyncio.sleep(0.05)

    async def query_sessions(self, qid: str = "q-1") -> dict:
        assert self.conn is not None
        ev = asyncio.Event()
        self._query_events[qid] = ev
        await self.conn.send_text(
            json.dumps({"type": "browser_query", "id": qid, "kind": "list_sessions", "limit": 50})
        )
        await asyncio.wait_for(ev.wait(), timeout=3.0)
        return self.query_results[qid]

    async def close(self) -> None:
        if self._task:
            self._task.cancel()
        if self.conn:
            await self.conn.close()


class BrokerAndMcpIntegrationTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "connector"
        self.app_data = Path(self.tmp.name) / "antigravity-cli"
        self.app_data.mkdir(parents=True)
        # Seed a real agy conversation DB
        db = self.app_data / "conversation_summaries.db"
        conn = sqlite3.connect(db)
        conn.execute(
            """
            CREATE TABLE conversation_summaries (
                conversation_id text PRIMARY KEY, title text, preview text,
                step_count integer, last_modified_time datetime, workspace_uris text,
                status text, source text, project_id text, agent_name text,
                parent_conversation_id text, nesting_depth integer,
                not_fully_idle numeric, killed numeric
            )
            """
        )
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "conv-A",
                "Work Session A",
                "",
                5,
                "2026-12-18 21:00:00+00:00",
                '["file:///tmp/my-repo"]',
                "CASCADE_RUN_STATUS_RUNNING",
                "",
                "default-cli-project",
                "",
                "",
                0,
                1,
                0,
            ),
        )
        conn.commit()
        conn.close()

        self.broker = broker.ConnectorBroker(
            root=self.root,
            app_data_dir=self.app_data,
            host="127.0.0.1",
            port=0,
        )
        self.port = await self.broker.start()
        self.secret = self.broker.secret

    async def asyncTearDown(self) -> None:
        await self.broker.stop()
        self.tmp.cleanup()

    async def test_auth_origin_and_session_query_without_agent(self) -> None:
        # Web origin rejected at HTTP upgrade
        with self.assertRaises(ws_proto.WebSocketError):
            await ws_proto.connect_websocket("127.0.0.1", self.port, origin="https://attacker.test")

        # Wrong pairing code denied
        bad = FakeBrowser(self.port, "wrong-secret-0123456789", "b-bad", "Bad")
        denied = await bad.connect()
        self.assertEqual(denied["type"], "pair_denied")

        # Browser without chrome-extension origin denied
        no_origin = FakeBrowser(self.port, self.secret, "b-noorigin", "NoOrigin")
        denied2 = await no_origin.connect(origin="")
        self.assertEqual(denied2["type"], "pair_denied")

        # Repeated auth failures trigger broker AuthRateLimiter lockout
        limiter = broker.AuthRateLimiter(max_failures=2, window_seconds=60.0, lockout_seconds=30.0)
        self.assertEqual(limiter.record_failure("127.0.0.1", now=100.0), 0.0)
        self.assertEqual(limiter.record_failure("127.0.0.1", now=101.0), 30.0)
        blocked, remaining = limiter.is_blocked("127.0.0.1", now=105.0)
        self.assertTrue(blocked)
        self.assertAlmostEqual(remaining, 26.0)
        limiter.record_success("127.0.0.1")
        self.assertEqual(limiter.is_blocked("127.0.0.1", now=106.0)[0], False)

        # Valid browser pairs and can list sessions directly from broker even with 0 agents
        b1 = FakeBrowser(self.port, self.secret, "browser-1", "Profile 1")
        paired = await b1.connect()
        self.assertEqual(paired["type"], "paired")
        self.assertTrue(paired["ok"])
        try:
            q = await b1.query_sessions("q-direct")
            self.assertTrue(q["ok"])
            self.assertEqual(q["data"]["sessions"][0]["id"], "conv-A")
            self.assertEqual(q["data"]["sessions"][0]["workspace"], "my-repo")
        finally:
            await b1.close()

    async def test_exact_routing_transfer_and_mcp_end_to_end(self) -> None:
        b1 = FakeBrowser(self.port, self.secret, "browser-1", "Profile 1")
        b2 = FakeBrowser(self.port, self.secret, "browser-2", "Profile 2")
        self.assertEqual((await b1.connect())["type"], "paired")
        self.assertEqual((await b2.connect())["type"], "paired")

        # Browser 2 returns a PNG dataUrl for screenshots
        png_bytes = b"\x89PNG\r\n\x1a\nFAKEPNG"
        b2.action_handler = lambda msg: (
            {
                "ok": True,
                "data": {"dataUrl": "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")},
            }
            if msg["action"]["kind"] == "screenshot"
            else {"ok": True, "data": {"browser": "browser-2", "tabId": msg["targetTabId"]}}
        )

        server = mcp_server.AgyConnectorMcpServer(
            root=self.root,
            app_data_dir=self.app_data,
            host="127.0.0.1",
            port=self.port,
            auto_start_broker=False,
        )
        # Start MCP client in a thread so our asyncio broker event loop stays free!
        await asyncio.to_thread(server.start)
        try:
            # Verify initialize & tools/list
            init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "agy-connector")
            list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            self.assertEqual(len(list_resp["result"]["tools"]), 17)

            # Companion session query now goes through the connected agent peer
            q = await b1.query_sessions("q-via-agent")
            self.assertTrue(q["ok"])
            self.assertEqual(q["data"]["sessions"][0]["id"], "conv-A")

            # Attach conv-A to Browser 1 tab 42
            await b1.attach("conv-A", 42)

            # Missing scope token fails closed on browser actions, and redacts browsers on bridge_status
            missing = await asyncio.to_thread(server.call_tool, "bridge_current_url", {})
            self.assertTrue(missing.get("isError"))
            unverified_status = json.loads(
                (await asyncio.to_thread(server.call_tool, "bridge_status", {}))["content"][0]["text"]
            )
            self.assertFalse(unverified_status["bridge"]["scopeVerified"])
            self.assertNotIn("browsers", unverified_status["bridge"])

            # Run real PreToolUse hook -> MCP call for conv-A
            hook_out = scope_bind.process_hook_payload(
                {
                    "conversationId": "conv-A",
                    "toolCall": {"id": "c1", "name": "mcp_agy-connector_chrome_bridge_current_url", "args": {}},
                },
                root=self.root,
            )
            tok = hook_out["overwrite"]["_agy_scope"]
            res = await asyncio.to_thread(server.call_tool, "bridge_current_url", {"_agy_scope": tok})
            self.assertFalse(res.get("isError", False))
            body = _unwrap_framed_json(res["content"][0]["text"])
            self.assertTrue(body["ok"])
            self.assertEqual(body["data"], {"browser": "browser-1", "tabId": 42})

            # Replaying the exact same token fails closed
            replay = await asyncio.to_thread(server.call_tool, "bridge_current_url", {"_agy_scope": tok})
            self.assertTrue(replay.get("isError"))

            # Unattached conv-B fails closed (never falls back to conv-A's tab!)
            hook_b = scope_bind.process_hook_payload(
                {
                    "conversationId": "conv-B",
                    "toolCall": {"id": "c2", "name": "mcp_agy-connector_chrome_bridge_current_url", "args": {}},
                },
                root=self.root,
            )
            res_b = await asyncio.to_thread(
                server.call_tool, "bridge_current_url", {"_agy_scope": hook_b["overwrite"]["_agy_scope"]}
            )
            self.assertTrue(res_b.get("isError"))
            self.assertIn("no Chrome tab is attached", res_b["content"][0]["text"])

            # Cross-browser ownership transfer: Browser 2 claims conv-A tab 99
            await b2.attach("conv-A", 99)
            await asyncio.sleep(0.05)
            self.assertEqual(len(b1.revocations), 1)
            self.assertEqual(b1.revocations[0]["sessionId"], "conv-A")

            # Stale binding_sync from Browser 1 MUST NOT steal conv-A back from Browser 2
            await b1.sync(
                [{"profileId": DEFAULT_PROFILE_ID, "sessionId": "conv-A", "tabIds": [42], "activeTabId": 42}]
            )
            await asyncio.sleep(0.05)

            # Screenshot for conv-A routes to Browser 2 and returns native MCP image block!
            hook_shot = scope_bind.process_hook_payload(
                {
                    "conversationId": "conv-A",
                    "toolCall": {"id": "c3", "name": "mcp_agy-connector_chrome_bridge_screenshot", "args": {}},
                },
                root=self.root,
            )
            shot = await asyncio.to_thread(
                server.call_tool, "bridge_screenshot", {"_agy_scope": hook_shot["overwrite"]["_agy_scope"]}
            )
            self.assertFalse(shot.get("isError", False))
            self.assertEqual(len(shot["content"]), 2)
            shot_meta = _unwrap_framed_json(shot["content"][0]["text"])
            self.assertTrue(shot_meta["ok"])
            self.assertEqual(shot["content"][1]["type"], "image")
            self.assertEqual(shot["content"][1]["mimeType"], "image/png")
            self.assertEqual(base64.b64decode(shot["content"][1]["data"]), png_bytes)
        finally:
            await asyncio.to_thread(server.stop)
            await b1.close()
            await b2.close()


if __name__ == "__main__":
    unittest.main()
