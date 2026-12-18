"""Thread-safe agent client for the multiplexed Agy Connector loopback broker."""

from __future__ import annotations

import asyncio
import fcntl
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Optional

from . import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_PROFILE_ID, PROTOCOL_VERSION, VERSION
from . import broker, scope_token, sessions, ws_proto


def _port_in_use(host: str, port: int) -> bool:
    """Return True if another process already holds *host*:*port* without triggering a noisy WS probe."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        sock.bind((host, port))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def ensure_broker_running(
    *,
    root: Optional[str | Path] = None,
    app_data_dir: Optional[str | Path] = None,
    host: str = DEFAULT_HOST,
    port: Optional[int] = None,
    wait_seconds: float = 4.0,
) -> bool:
    """Start the detached loopback broker if nothing holds *host*:*port* (cross-process locked)."""
    resolved_root = scope_token.connector_root(root)
    resolved_port = int(port or os.environ.get("AGY_CONNECTOR_PORT", DEFAULT_PORT))
    safe_host = broker.require_loopback_host(host)
    scope_token.load_or_create_secret(resolved_root)

    if _port_in_use(safe_host, resolved_port):
        return True

    lock_file = broker.launch_lock_path(resolved_root)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_file, "a+", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            if _port_in_use(safe_host, resolved_port):
                return True

            broker_script = Path(__file__).resolve().with_name("broker.py")
            cmd = [
                sys.executable,
                str(broker_script),
                "--serve",
                "--host",
                safe_host,
                "--port",
                str(resolved_port),
                "--root",
                str(resolved_root),
            ]
            if app_data_dir:
                cmd.extend(["--app-data-dir", str(app_data_dir)])

            log_file = broker.log_path(resolved_root)
            log_fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fd,
                    stderr=log_fd,
                    start_new_session=True,
                    close_fds=True,
                )
            finally:
                os.close(log_fd)

            deadline = time.monotonic() + max(0.5, wait_seconds)
            while time.monotonic() < deadline:
                if _port_in_use(safe_host, resolved_port):
                    return True
                time.sleep(0.05)
            return _port_in_use(safe_host, resolved_port)
        finally:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass


class BridgeClient:
    """Thread-safe synchronous facade connecting an agy MCP server to the local broker."""

    def __init__(
        self,
        *,
        profile_id: str = DEFAULT_PROFILE_ID,
        root: Optional[str | Path] = None,
        app_data_dir: Optional[str | Path] = None,
        host: str = DEFAULT_HOST,
        port: Optional[int] = None,
        auto_start_broker: bool = True,
    ) -> None:
        self.profile_id = broker.clean_id(profile_id, "profileId")
        self.root = scope_token.connector_root(root)
        self.app_data_dir = app_data_dir
        self.host = broker.require_loopback_host(host)
        self.port = int(port or os.environ.get("AGY_CONNECTOR_PORT", DEFAULT_PORT))
        self.auto_start_broker = auto_start_broker
        self.agent_id = f"agy-{os.getpid()}-{secrets.token_hex(6)}"
        self.process_id = str(os.getpid())
        self.secret = scope_token.load_or_create_secret(self.root)

        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.thread: Optional[threading.Thread] = None
        self._main_task: Optional[asyncio.Task] = None
        self._conn: Optional[ws_proto.WebSocketConnection] = None
        self.connected = False
        self.last_error: Optional[str] = None
        self.broker_state: dict[str, Any] = {
            "protocol": PROTOCOL_VERSION,
            "brokerVersion": VERSION,
            "browsers": [],
            "agentProfiles": [],
            "bindings": [],
        }
        self._pending: dict[str, asyncio.Future] = {}
        self._counter = 0
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._next_broker_start = 0.0

    @property
    def url(self) -> str:
        return f"ws://{self.host}:{self.port}"

    def start(self, wait: float = 5.0) -> "BridgeClient":
        if self.thread is not None:
            return self
        if self.auto_start_broker:
            try:
                ensure_broker_running(
                    root=self.root,
                    app_data_dir=self.app_data_dir,
                    host=self.host,
                    port=self.port,
                )
            except Exception as exc:
                self.last_error = f"could not start broker: {type(exc).__name__}"
        self.thread = threading.Thread(
            target=self._thread_main,
            name=f"agy-connector-{self.agent_id}",
            daemon=True,
        )
        self.thread.start()
        self._ready.wait(timeout=wait)
        return self

    def stop(self, wait: float = 3.0) -> None:
        self._stop.set()
        if self.loop and self.loop.is_running():
            task = self._main_task
            if task is not None:
                self.loop.call_soon_threadsafe(task.cancel)
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=wait)
        self.thread = None

    def _thread_main(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self._main_task = self.loop.create_task(self._connect_forever())
            self.loop.run_until_complete(self._main_task)
        except asyncio.CancelledError:
            pass
        finally:
            self.connected = False
            self._conn = None
            self._main_task = None
            try:
                self.loop.run_until_complete(self.loop.shutdown_asyncgens())
            except Exception:
                pass
            self.loop.close()

    async def _connect_forever(self) -> None:
        backoff = 0.3
        while not self._stop.is_set():
            try:
                self.secret = scope_token.load_or_create_secret(self.root)
                conn = await ws_proto.connect_websocket(self.host, self.port, timeout=5.0)
                await self._run_session(conn)
                backoff = 0.3
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.connected = False
                self._conn = None
                self.last_error = str(exc)[:200]
                self._fail_pending("broker connection lost")
                if self.auto_start_broker and time.monotonic() >= self._next_broker_start:
                    self._next_broker_start = time.monotonic() + 3.0
                    try:
                        await asyncio.to_thread(
                            ensure_broker_running,
                            root=self.root,
                            app_data_dir=self.app_data_dir,
                            host=self.host,
                            port=self.port,
                            wait_seconds=2.5,
                        )
                    except Exception:
                        pass
                await asyncio.sleep(backoff)
                backoff = min(backoff * 1.7, 5.0)

    async def _run_session(self, conn: ws_proto.WebSocketConnection) -> None:
        try:
            raw = await conn.recv_text(timeout=5.0)
            challenge = json.loads(raw)
            if not isinstance(challenge, dict) or challenge.get("type") != "challenge":
                raise RuntimeError("broker did not send challenge")
            if challenge.get("protocol") != PROTOCOL_VERSION:
                raise RuntimeError(
                    f"broker protocol mismatch (got {challenge.get('protocol')}, expected {PROTOCOL_VERSION})"
                )
            if challenge.get("brokerVersion") != VERSION:
                raise RuntimeError(
                    f"broker version mismatch (got {challenge.get('brokerVersion')}, expected {VERSION})"
                )
            server_nonce = str(challenge.get("nonce") or "")
            if len(server_nonce) < 16:
                raise RuntimeError("invalid broker challenge nonce")

            client_nonce = secrets.token_hex(16)
            proof = scope_token.hmac_hex(self.secret, f"agent:{self.agent_id}:{server_nonce}")
            await conn.send_text(
                json.dumps(
                    {
                        "type": "hello",
                        "role": "agent",
                        "agentId": self.agent_id,
                        "profileId": self.profile_id,
                        "processId": self.process_id,
                        "protocol": PROTOCOL_VERSION,
                        "nonce": client_nonce,
                        "proof": proof,
                    }
                )
            )

            reply = json.loads(await conn.recv_text(timeout=5.0))
            if not isinstance(reply, dict) or reply.get("type") != "paired":
                reason = reply.get("reason") if isinstance(reply, dict) else "pairing rejected"
                raise RuntimeError(str(reason))
            if reply.get("ok") is not True:
                raise RuntimeError("broker did not confirm pairing")
            expected = scope_token.hmac_hex(
                self.secret, f"broker:agent:{self.agent_id}:{client_nonce}"
            )
            if not hmac.compare_digest(str(reply.get("proof") or ""), expected):
                raise RuntimeError("broker identity proof failed")

            state = reply.get("brokerState")
            if isinstance(state, dict):
                self.broker_state = state
            self._conn = conn
            self.connected = True
            self.last_error = None
            self._ready.set()

            while not self._stop.is_set():
                text = await conn.recv_text()
                msg = json.loads(text)
                if not isinstance(msg, dict):
                    continue
                await self._on_message(conn, msg)
        finally:
            self.connected = False
            self._conn = None
            self._fail_pending("broker connection closed")
            await conn.close()

    async def _on_message(self, conn: ws_proto.WebSocketConnection, msg: dict) -> None:
        kind = str(msg.get("type") or "")
        if kind == "broker_state":
            data = msg.get("data")
            if isinstance(data, dict):
                self.broker_state = data
        elif kind == "pong":
            state = msg.get("brokerState")
            if isinstance(state, dict):
                self.broker_state = state
            req_id = str(msg.get("id") or "")
            fut = self._pending.pop(req_id, None)
            if fut and not fut.done():
                fut.set_result({"ok": True, "brokerState": self.broker_state})
        elif kind == "action_result":
            req_id = str(msg.get("id") or "")
            fut = self._pending.pop(req_id, None)
            if fut and not fut.done():
                if msg.get("ok") is True:
                    fut.set_result({"ok": True, "data": msg.get("data")})
                else:
                    fut.set_result({"ok": False, "error": str(msg.get("error") or "browser action failed")})
        elif kind == "agent_query":
            asyncio.create_task(self._answer_query(conn, msg))

    async def _answer_query(self, conn: ws_proto.WebSocketConnection, msg: dict) -> None:
        req_id = str(msg.get("id") or "")
        if not req_id:
            return
        kind = str(msg.get("kind") or "")
        if kind == "list_sessions":
            limit = msg.get("limit") or sessions.MAX_SESSIONS
            result = await asyncio.to_thread(
                sessions.list_sessions, limit, app_data_dir=self.app_data_dir
            )
        else:
            result = {"ok": False, "error": f"unsupported query: {kind}"}
        payload: dict[str, Any] = {"type": "agent_query_result", "id": req_id}
        if result.get("ok"):
            payload["ok"] = True
            payload["data"] = result.get("data")
        else:
            payload["ok"] = False
            payload["error"] = str(result.get("error") or "query failed")[:300]
        try:
            await conn.send_text(json.dumps(payload))
        except Exception:
            pass

    def _fail_pending(self, reason: str) -> None:
        for req_id, fut in list(self._pending.items()):
            self._pending.pop(req_id, None)
            if not fut.done():
                fut.set_result({"ok": False, "error": reason})

    # -- synchronous RPC helpers ---------------------------------------------

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{self._counter}-{secrets.token_hex(4)}"

    def refresh_status(self, session_id: Optional[str] = None, timeout: float = 3.0) -> dict:
        if self.connected and self.loop and self.loop.is_running():
            async def _ping() -> dict:
                if not self._conn:
                    return {"ok": False}
                req_id = self._next_id("ping")
                fut: asyncio.Future = asyncio.get_running_loop().create_future()
                self._pending[req_id] = fut
                try:
                    await self._conn.send_text(json.dumps({"type": "ping", "id": req_id}))
                    return await asyncio.wait_for(fut, timeout=timeout)
                except Exception:
                    self._pending.pop(req_id, None)
                    return {"ok": False}

            try:
                asyncio.run_coroutine_threadsafe(_ping(), self.loop).result(timeout=timeout + 0.5)
            except Exception:
                pass

        browsers = self.broker_state.get("browsers") or []
        bindings = self.broker_state.get("bindings") or []
        session_binding = None
        if session_id:
            for item in bindings:
                if item.get("profileId") == self.profile_id and item.get("sessionId") == session_id:
                    session_binding = item
                    break
        return {
            "connected": self.connected,
            "brokerUrl": self.url,
            "version": VERSION,
            "protocol": PROTOCOL_VERSION,
            "profileId": self.profile_id,
            "sessionId": session_id,
            "browserCount": len(browsers),
            "browsers": [
                {
                    "browserId": b.get("browserId"),
                    "browserName": b.get("browserName"),
                    "bindingCount": len(b.get("bindings") or []),
                }
                for b in browsers
            ],
            "attached": session_binding is not None,
            "binding": session_binding,
            "lastError": self.last_error,
        }

    def request(
        self,
        action: dict[str, Any],
        *,
        session_id: str,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        if not session_id:
            return {"ok": False, "error": "missing conversation scope"}
        if not self.connected or not self.loop or not self.loop.is_running():
            return {
                "ok": False,
                "error": self.last_error or "not connected to the Agy Connector local broker",
            }

        async def _send() -> dict[str, Any]:
            if not self._conn:
                return {"ok": False, "error": "broker socket is not open"}
            req_id = self._next_id("act")
            fut: asyncio.Future = asyncio.get_running_loop().create_future()
            self._pending[req_id] = fut
            payload = {
                "type": "action",
                "id": req_id,
                "scope": {"profileId": self.profile_id, "sessionId": session_id},
                "action": action,
                "timeout": timeout,
            }
            try:
                await self._conn.send_text(json.dumps(payload))
                return await asyncio.wait_for(fut, timeout=timeout + 2.0)
            except asyncio.TimeoutError:
                self._pending.pop(req_id, None)
                return {"ok": False, "error": "browser action timed out"}
            except Exception as exc:
                self._pending.pop(req_id, None)
                return {"ok": False, "error": str(exc)[:300]}

        try:
            return asyncio.run_coroutine_threadsafe(_send(), self.loop).result(timeout=timeout + 3.0)
        except Exception as exc:
            return {"ok": False, "error": f"bridge request failed: {exc}"[:300]}
