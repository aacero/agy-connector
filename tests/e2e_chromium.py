#!/usr/bin/env python3
"""Headless Chromium end-to-end acceptance test for Agy Connector (zero external dependencies).

Launches real headless Chromium with the unpacked MV3 extension loaded, starts the real
local broker and MCP server, pairs via the extension's sidepanel/service worker over CDP,
verifies live agy conversation listing in the side panel, attaches a tab, and drives real
DOM interactions + screenshots through PreToolUse hook -> MCP -> Broker -> Chrome Extension.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
from contextlib import contextmanager
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse
from urllib.request import urlopen

REPO_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = REPO_ROOT / "extension"
PLUGIN_DIR = REPO_ROOT / "agy-plugin"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

sys.path.insert(0, str(PLUGIN_DIR))

from connector import DEFAULT_PROFILE_ID, mcp_server, scope_token, ws_proto
from hooks import scope_bind


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_chromium(explicit: Optional[str] = None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if p.is_file():
            return p
        raise RuntimeError(f"Browser binary not found: {p}")

    env_bin = os.environ.get("CHROME_BINARY")
    if env_bin:
        p = Path(env_bin).expanduser().resolve()
        if p.is_file():
            return p

    for name in ("google-chrome-for-testing", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return Path(found).resolve()

    if sys.platform == "darwin":
        for mac_path in (
            Path("/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ):
            if mac_path.is_file():
                return mac_path

    raise RuntimeError("Chromium / Chrome for Testing not found (set CHROME_BINARY)")


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: Any) -> None:
        return


class QuietHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def handle_error(self, _request: Any, _client_address: Any) -> None:
        return


@contextmanager
def fixture_server():
    handler = functools.partial(QuietHandler, directory=str(FIXTURES_DIR))
    server = QuietHttpServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)


def seed_agy_db(app_data_dir: Path) -> None:
    app_data_dir.mkdir(parents=True, exist_ok=True)
    db = app_data_dir / "conversation_summaries.db"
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
    conn.executemany(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [
            (
                "conv-alpha",
                "Alpha Live Session",
                "",
                5,
                "2026-12-18 21:05:00+00:00",
                '["file:///home/tester/Projects/agy-connector"]',
                "CASCADE_RUN_STATUS_RUNNING",
                "",
                "default-cli-project",
                "",
                "",
                0,
                1,
                0,
            ),
            (
                "conv-beta",
                "Beta Isolated Session",
                "",
                2,
                "2026-12-18 20:00:00+00:00",
                '["file:///home/tester/Projects/other"]',
                "CASCADE_RUN_STATUS_IDLE",
                "",
                "default-cli-project",
                "",
                "",
                0,
                0,
                0,
            ),
        ],
    )
    conn.commit()
    conn.close()


class StdlibCdpClient:
    """Minimal synchronous CDP client backed by our pure-stdlib ws_proto."""

    def __init__(self, ws_url: str) -> None:
        parsed = urlparse(ws_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = int(parsed.port or 80)
        self.path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.loop = asyncio.new_event_loop()
        self.conn = self.loop.run_until_complete(
            ws_proto.connect_websocket(self.host, self.port, self.path, timeout=8.0)
        )
        self.counter = 0

    def close(self) -> None:
        try:
            self.loop.run_until_complete(self.conn.close())
        finally:
            self.loop.close()

    def call(self, method: str, params: Optional[dict[str, Any]] = None, timeout: float = 20.0) -> dict[str, Any]:
        self.counter += 1
        req_id = self.counter

        async def _rpc() -> dict[str, Any]:
            await self.conn.send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"CDP {method} timed out")
                raw = await self.conn.recv_text(timeout=remaining)
                msg = json.loads(raw)
                if msg.get("id") != req_id:
                    continue
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result") or {}

        return self.loop.run_until_complete(_rpc())

    def evaluate(self, expression: str, timeout: float = 20.0) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": True,
                "returnByValue": True,
                "userGesture": True,
            },
            timeout=timeout,
        )
        if res.get("exceptionDetails"):
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        remote = res.get("result") or {}
        if remote.get("subtype") == "error":
            raise RuntimeError(f"JS error: {remote.get('description')}")
        return remote.get("value")


def http_json(url: str) -> Any:
    with urlopen(url, timeout=2.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_targets(debug_port: int, predicate, browser_proc: subprocess.Popen, log_path: Path, timeout: float = 30.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    last: list[dict] = []
    while time.monotonic() < deadline:
        if browser_proc.poll() is not None:
            break
        try:
            last = http_json(f"http://127.0.0.1:{debug_port}/json/list")
            if predicate(last):
                return last
        except Exception:
            pass
        time.sleep(0.15)
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:] if log_path.is_file() else ""
    raise RuntimeError(
        f"Timed out waiting for Chromium targets (poll={browser_proc.poll()}, "
        f"targets={[(t.get('type'), t.get('url')) for t in last]})\n--- browser.log ---\n{tail}"
    )


def call_mcp_with_hook(
    server: mcp_server.AgyConnectorMcpServer,
    state_root: Path,
    conversation_id: str,
    tool_name: str,
    args: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    hook_out = scope_bind.process_hook_payload(
        {
            "conversationId": conversation_id,
            "toolCall": {
                "id": f"e2e-{tool_name}",
                "name": f"mcp_agy-connector_chrome_{tool_name}",
                "args": dict(args or {}),
            },
        },
        root=state_root,
    )
    assert hook_out.get("decision") == "allow", f"hook denied {tool_name}: {hook_out}"
    merged = {**(args or {}), **hook_out.get("overwrite", {})}
    return server.call_tool(tool_name, merged)


def parse_tool_json(mcp_result: dict[str, Any], *, expect_framed: bool = True) -> dict[str, Any]:
    raw = mcp_result["content"][0]["text"]
    if not expect_framed:
        return json.loads(raw)
    lines = raw.splitlines()
    assert lines[0].startswith("[BEGIN UNTRUSTED BROWSER DATA ("), f"missing untrusted frame header: {lines[0]!r}"
    assert lines[-1].startswith("[END UNTRUSTED BROWSER DATA nonce="), f"missing untrusted frame footer: {lines[-1]!r}"
    return json.loads("\n".join(lines[1:-1]))


def run_e2e(browser_binary: Path, headed: bool = False) -> None:
    broker_port = free_port()
    debug_port = free_port()

    with tempfile.TemporaryDirectory(prefix="agy-connector-e2e-") as tmp, fixture_server() as http_port:
        tmp_root = Path(tmp)
        state_root = tmp_root / "state"
        app_data_dir = tmp_root / "antigravity-cli"
        chrome_data = tmp_root / "chrome-profile"
        seed_agy_db(app_data_dir)
        secret = scope_token.load_or_create_secret(state_root)

        broker_log = (tmp_root / "broker.log").open("w", encoding="utf-8")
        broker_proc = subprocess.Popen(
            [
                sys.executable,
                str(PLUGIN_DIR / "connector" / "broker.py"),
                "--serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(broker_port),
                "--root",
                str(state_root),
                "--app-data-dir",
                str(app_data_dir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=broker_log,
            stderr=subprocess.STDOUT,
        )
        browser_proc = None
        server = None
        cdp_panel = None

        try:
            # Wait for broker port
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", broker_port), timeout=0.2):
                        break
                except OSError:
                    if broker_proc.poll() is not None:
                        raise RuntimeError("Broker exited prematurely")
                    time.sleep(0.1)

            # Launch headless Chromium with unpacked MV3 extension
            browser_log_path = tmp_root / "browser.log"
            browser_log = browser_log_path.open("w", encoding="utf-8")
            chrome_args = [
                str(browser_binary),
                f"--user-data-dir={chrome_data}",
                f"--remote-debugging-port={debug_port}",
                "--remote-allow-origins=*",
                f"--disable-extensions-except={EXTENSION_DIR}",
                f"--load-extension={EXTENSION_DIR}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--window-size=1280,900",
                f"http://127.0.0.1:{http_port}/page-a.html",
            ]
            if not headed:
                chrome_args.insert(1, "--headless=new")

            browser_proc = subprocess.Popen(
                chrome_args,
                stdin=subprocess.DEVNULL,
                stdout=browser_log,
                stderr=subprocess.STDOUT,
            )

            # Wait for extension service worker target to discover exact extension ID
            targets = wait_targets(
                debug_port,
                lambda items: any(
                    t.get("type") == "service_worker" and t.get("url", "").endswith("/src/background.js")
                    for t in items
                ),
                browser_proc,
                browser_log_path,
            )
            sw = next(
                t for t in targets if t.get("type") == "service_worker" and t.get("url", "").endswith("/src/background.js")
            )
            ext_id = urlparse(sw["url"]).hostname
            assert ext_id and len(ext_id) == 32, f"unexpected extension id: {sw['url']}"
            print(f"[e2e] Extension loaded: chrome-extension://{ext_id}", flush=True)

            # Open sidepanel.html in a tab via browser CDP Target.createTarget so we test the real UI + runtime APIs
            browser_info = http_json(f"http://127.0.0.1:{debug_port}/json/version")
            cdp_browser = StdlibCdpClient(browser_info["webSocketDebuggerUrl"])
            try:
                panel_url = f"chrome-extension://{ext_id}/src/sidepanel.html"
                cdp_browser.call("Target.createTarget", {"url": panel_url})
            finally:
                cdp_browser.close()

            panel_targets = wait_targets(
                debug_port,
                lambda items: any(t.get("type") == "page" and t.get("url") == panel_url for t in items),
                browser_proc,
                browser_log_path,
            )
            panel_target = next(t for t in panel_targets if t.get("type") == "page" and t.get("url") == panel_url)

            cdp_panel = StdlibCdpClient(panel_target["webSocketDebuggerUrl"])
            cdp_panel.call("Runtime.enable")

            # Wait for sidepanel runtime APIs, then configure broker URL + pairing code and connect
            pair_js = f"""
            (async () => {{
              const saveRes = await chrome.runtime.sendMessage({{
                cmd: "saveSettings",
                settings: {{
                  bridgeUrl: {json.dumps(f"ws://127.0.0.1:{broker_port}")},
                  pairingCode: {json.dumps(secret)},
                  showOverlay: true,
                  trustedInput: false
                }}
              }});
              if (!saveRes?.ok) throw new Error("saveSettings failed: " + JSON.stringify(saveRes));
              const connRes = await chrome.runtime.sendMessage({{
                cmd: "connect",
                browserName: "Chromium E2E"
              }});
              if (!connRes?.ok) throw new Error("connect failed: " + JSON.stringify(connRes));
              const deadline = Date.now() + 10000;
              while (Date.now() < deadline) {{
                const st = await chrome.runtime.sendMessage({{ cmd: "getState" }});
                if (st?.paired) return st;
                await new Promise(r => setTimeout(r, 100));
              }}
              throw new Error("Extension did not reach paired state");
            }})()
            """
            paired_state = cdp_panel.evaluate(pair_js)
            assert paired_state["paired"] is True
            print("[e2e] Extension paired with broker via mutual HMAC", flush=True)

            # Verify side panel receives live agy conversations over the companion session query
            sessions_res = cdp_panel.evaluate(
                "(async () => await chrome.runtime.sendMessage({ cmd: 'listSessions', limit: 50 }))()"
            )
            assert sessions_res["ok"] is True, f"listSessions failed: {sessions_res}"
            sess_ids = [s["id"] for s in sessions_res["data"]["sessions"]]
            assert sess_ids == ["conv-alpha", "conv-beta"], f"unexpected sessions: {sess_ids}"
            print(f"[e2e] Companion session service returned: {sess_ids}", flush=True)

            # Find page-a.html tab and attach it exclusively to conv-alpha
            attach_js = f"""
            (async () => {{
              const tabs = await chrome.tabs.query({{}});
              const target = tabs.find(t => (t.url || "").includes("/page-a.html"));
              if (!target) throw new Error("page-a.html tab not found: " + JSON.stringify(tabs.map(t => t.url)));
              const res = await chrome.runtime.sendMessage({{
                cmd: "attachTab",
                profileId: {json.dumps(DEFAULT_PROFILE_ID)},
                sessionId: "conv-alpha",
                tabId: target.id
              }});
              if (!res?.ok) throw new Error("attachTab failed: " + JSON.stringify(res));
              return target.id;
            }})()
            """
            page_a_tab_id = cdp_panel.evaluate(attach_js)
            print(f"[e2e] Attached page-a.html (tab {page_a_tab_id}) to conv-alpha", flush=True)

            # Start real MCP server connected to the broker
            server = mcp_server.AgyConnectorMcpServer(
                root=state_root,
                app_data_dir=app_data_dir,
                host="127.0.0.1",
                port=broker_port,
                auto_start_broker=False,
            )
            server.start()

            # 1. bridge_status verifies exact attachment per conversation (raw Hub JSON, not framed)
            st_a = parse_tool_json(call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_status"), expect_framed=False)
            assert st_a["ok"] is True and st_a["bridge"]["attached"] is True
            assert st_a["bridge"]["binding"]["activeTabId"] == page_a_tab_id

            st_b = parse_tool_json(call_mcp_with_hook(server, state_root, "conv-beta", "bridge_status"), expect_framed=False)
            assert st_b["ok"] is True and st_b["bridge"]["attached"] is False

            # 2. Unattached conversation conv-beta MUST fail closed
            unattached = call_mcp_with_hook(server, state_root, "conv-beta", "bridge_current_url")
            assert unattached.get("isError") is True
            assert "no Chrome tab is attached" in unattached["content"][0]["text"]
            print("[e2e] Unattached conversation failed closed", flush=True)

            # 3. bridge_snapshot on conv-alpha: verifies refs, redaction, hidden DOM exclusion, backslash escaping
            snap_res = call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_snapshot")
            assert not snap_res.get("isError"), f"snapshot error: {snap_res}"
            snap = parse_tool_json(snap_res)["data"]
            content = snap["content"]
            assert "HIDDEN_SECRET_MUST_NOT_LEAK" not in content
            assert "hunter2-super-secret" not in content
            assert '[redacted]' in content, f"password input not redacted:\n{content}"
            assert '(sensitive)' in content, f"password input not marked sensitive without ref:\n{content}"
            assert 'C:\\\\path' in content, f"backslash not escaped:\n{content}"
            assert "token=REDACTED" in content and "page=2" in content, f"URL secret not redacted:\n{content}"

            note_ref = re.search(r'textbox "Enter note" \[(ref_\d+)\]', content).group(1)
            select_ref = re.search(r'combobox[^\n]*\[(ref_\d+)\]', content).group(1)
            btn_ref = re.search(r'button "Apply[^\n]*\[(ref_\d+)\]', content).group(1)
            print(f"[e2e] Snapshot verified (refs: {note_ref}, {select_ref}, {btn_ref})", flush=True)

            # 4. Type, select, click -> verify DOM updated via bridge_read
            for tool, tool_args in (
                ("bridge_type", {"ref": note_ref, "text": "hello from agy"}),
                ("bridge_select", {"ref": select_ref, "value": "prod"}),
                ("bridge_click", {"ref": btn_ref}),
            ):
                r = call_mcp_with_hook(server, state_root, "conv-alpha", tool, tool_args)
                assert not r.get("isError"), f"{tool} failed: {r}"

            read_res = parse_tool_json(call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_read"))
            assert "Applied: hello from agy (prod)" in read_res["data"]["text"]
            assert "HIDDEN_SECRET_MUST_NOT_LEAK" not in read_res["data"]["text"]
            print("[e2e] Live DOM type/select/click/read verified", flush=True)

            # 5. Native MCP screenshot capture (with verified redaction of password input on page-a!)
            shot_res = call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_screenshot")
            assert not shot_res.get("isError"), f"screenshot failed: {shot_res}"
            assert len(shot_res["content"]) == 2
            shot_meta = parse_tool_json(shot_res)
            assert shot_meta["ok"] is True and shot_meta["redacted"] is True, f"password field should trigger screenshot redaction: {shot_meta}"
            img_block = shot_res["content"][1]
            assert img_block["type"] == "image" and img_block["mimeType"] == "image/png"
            raw_png = base64.b64decode(img_block["data"])
            assert raw_png[:8] == b"\x89PNG\r\n\x1a\n" and len(raw_png) > 500
            print(f"[e2e] Native redacted MCP PNG screenshot verified ({len(raw_png)} bytes)", flush=True)

            # 5b. Pause / Kill switch blocks actions and resumes cleanly
            cdp_panel.evaluate("(async () => await chrome.runtime.sendMessage({ cmd: 'setPaused', paused: true }))()")
            paused_res = call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_read")
            assert paused_res.get("isError") is True and "paused" in paused_res["content"][0]["text"].lower()
            cdp_panel.evaluate("(async () => await chrome.runtime.sendMessage({ cmd: 'setPaused', paused: false }))()")
            resumed_res = call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_read")
            assert not resumed_res.get("isError"), f"resume failed: {resumed_res}"
            print("[e2e] Pause / Kill switch block & resume verified", flush=True)

            # 5c. Password manager domain blocked
            blocked_nav = call_mcp_with_hook(
                server, state_root, "conv-alpha", "bridge_open", {"url": "https://vault.bitwarden.com/"}
            )
            assert blocked_nav.get("isError") is True and "blocked" in blocked_nav["content"][0]["text"].lower()
            print("[e2e] Password manager domain block verified", flush=True)

            # 5d. Optional same-origin lock blocks cross-origin navigation while allowing same-origin
            cdp_panel.evaluate(
                "(async () => await chrome.runtime.sendMessage({ cmd: 'saveSettings', settings: { sameOriginOnly: true } }))()"
            )
            cross_nav = call_mcp_with_hook(
                server, state_root, "conv-alpha", "bridge_open", {"url": "https://example.com/"}
            )
            assert cross_nav.get("isError") is True and "same-origin" in cross_nav["content"][0]["text"].lower()
            cdp_panel.evaluate(
                "(async () => await chrome.runtime.sendMessage({ cmd: 'saveSettings', settings: { sameOriginOnly: false } }))()"
            )
            print("[e2e] Same-origin lock verified", flush=True)

            # 6. Scoped multi-tab lifecycle (new -> list -> switch -> close) + navigate URL redaction
            new_tab = parse_tool_json(
                call_mcp_with_hook(
                    server,
                    state_root,
                    "conv-alpha",
                    "bridge_tab",
                    {"action": "new", "url": f"http://127.0.0.1:{http_port}/page-b.html?token=topsecret999&q=ok"},
                )
            )
            assert new_tab["ok"] is True
            listed = parse_tool_json(
                call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_tab", {"action": "list"})
            )
            assert len(listed["data"]["tabs"]) == 2
            cur_url = parse_tool_json(call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_current_url"))
            assert "token=REDACTED" in cur_url["data"]["url"] and "q=ok" in cur_url["data"]["url"]

            switched = parse_tool_json(
                call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_tab", {"action": "switch", "index": 0})
            )
            assert switched["ok"] is True
            closed = parse_tool_json(
                call_mcp_with_hook(server, state_root, "conv-alpha", "bridge_tab", {"action": "close", "index": 1})
            )
            assert closed["ok"] is True
            print("[e2e] Scoped tab new/list/switch/close & URL redaction verified", flush=True)
            print("[e2e] ALL HEADLESS CHROMIUM E2E CHECKS PASSED.", flush=True)
        finally:
            if server is not None:
                server.stop()
            if cdp_panel is not None:
                cdp_panel.close()
            if browser_proc is not None:
                browser_proc.terminate()
                try:
                    browser_proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    browser_proc.kill()
            broker_proc.terminate()
            try:
                broker_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                broker_proc.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="Headless Chromium E2E test for Agy Connector")
    parser.add_argument("--browser", default=None, help="Explicit path to Chromium / Chrome for Testing")
    parser.add_argument("--headed", action="store_true", help="Run Chromium visibly instead of --headless=new")
    args = parser.parse_args()
    binary = find_chromium(args.browser)
    run_e2e(binary, headed=args.headed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
