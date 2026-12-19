"""Multiplexed loopback WebSocket broker for Agy Connector.

One detached broker process owns 127.0.0.1:8769 (configurable). Chrome extension
instances authenticate as role="browser" and agy MCP servers / CLI clients
authenticate as role="agent" using role-bound mutual HMAC-SHA256 over the local
pairing secret. The broker routes exact (profileId, sessionId) browser actions
to the owning Chrome profile and serves conversation lists to the side panel.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from dataclasses import dataclass, field
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from typing import Any, Optional

# Support both `python3 -m connector.broker` and direct script execution `python3 broker.py --serve`
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from connector import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_PROFILE_ID, PROTOCOL_VERSION, VERSION
from connector import scope_token, sessions, ws_proto

BROKER_VERSION = VERSION
MAX_FRAME_BYTES = 8 * 1024 * 1024
MAX_TEXT_CHARS = 2_000_000
MAX_BINDINGS_PER_BROWSER = 256
MAX_TABS_PER_BINDING = 64
MAX_PENDING_QUERIES_PER_BROWSER = 4
MAX_UNAUTHENTICATED_CONNS = 32
QUERY_TIMEOUT_SECONDS = 15.0
ACTION_TIMEOUT_MAX = 120.0
CLIENT_ID_RE = scope_token.CLIENT_ID_RE
EXTENSION_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}$")


@dataclass
class _AuthRateRecord:
    failures: deque[float]
    blocked_until: float = 0.0
    last_touch: float = 0.0
    lockout_count: int = 0


class AuthRateLimiter:
    """Bounded sliding-window auth failure limiter for the local WebSocket broker."""

    def __init__(
        self,
        max_failures: int = 10,
        window_seconds: float = 60.0,
        lockout_seconds: float = 30.0,
        max_lockout_seconds: float = 300.0,
        max_keys: int = 256,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_lockout_seconds = max_lockout_seconds
        self.max_keys = max_keys
        self._records: dict[str, _AuthRateRecord] = {}

    def _evict_if_needed(self, now: float) -> None:
        if len(self._records) < self.max_keys:
            return
        expired = [
            k
            for k, r in self._records.items()
            if r.blocked_until <= now and (not r.failures or r.failures[-1] < now - self.window_seconds)
        ]
        for k in expired:
            self._records.pop(k, None)
        if len(self._records) >= self.max_keys:
            oldest = sorted(self._records.items(), key=lambda kv: kv[1].last_touch)
            for k, _ in oldest[: max(1, len(self._records) - self.max_keys + 1)]:
                self._records.pop(k, None)

    def is_blocked(self, key: str, now: Optional[float] = None) -> tuple[bool, float]:
        t = time.monotonic() if now is None else now
        rec = self._records.get(key)
        if not rec or rec.blocked_until <= t:
            return False, 0.0
        return True, rec.blocked_until - t

    def record_failure(self, key: str, now: Optional[float] = None) -> float:
        t = time.monotonic() if now is None else now
        if key not in self._records:
            self._evict_if_needed(t)
            self._records[key] = _AuthRateRecord(deque(), 0.0, t)
        rec = self._records[key]
        rec.last_touch = t
        cutoff = t - self.window_seconds
        while rec.failures and rec.failures[0] < cutoff:
            rec.failures.popleft()
        rec.failures.append(t)
        if len(rec.failures) >= self.max_failures:
            duration = min(self.max_lockout_seconds, self.lockout_seconds * (2 ** rec.lockout_count))
            rec.lockout_count += 1
            rec.blocked_until = t + duration
            rec.failures.clear()
            return duration
        return 0.0

    def record_success(self, key: str) -> None:
        self._records.pop(key, None)


def require_loopback_host(host: str) -> str:
    """Reject every bind target that could expose the broker beyond this machine."""
    value = str(host or "").strip()
    try:
        if ipaddress.ip_address(value).is_loopback:
            return value
    except ValueError:
        pass
    if value.lower() == "localhost":
        try:
            addrs = {
                item[4][0] for item in socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
            }
            if addrs and all(ipaddress.ip_address(a).is_loopback for a in addrs):
                return value
        except (OSError, ValueError):
            pass
    raise ValueError("Agy Connector broker host must be a loopback address")


def clean_id(value: Any, field_name: str) -> str:
    text = str(value or "").strip()
    if not CLIENT_ID_RE.fullmatch(text):
        raise ValueError(f"invalid {field_name}")
    return text


def state_path(root: Optional[str | Path] = None) -> Path:
    return scope_token.connector_root(root) / f"broker-state-v{PROTOCOL_VERSION}.json"


def log_path(root: Optional[str | Path] = None) -> Path:
    return scope_token.connector_root(root) / "broker.log"


def pid_path(root: Optional[str | Path] = None) -> Path:
    return scope_token.connector_root(root) / "broker.pid"


def launch_lock_path(root: Optional[str | Path] = None) -> Path:
    return scope_token.connector_root(root) / "broker.launch.lock"


def scope_key(profile_id: str, session_id: str) -> str:
    return f"{clean_id(profile_id, 'profileId')}\x1f{clean_id(session_id, 'sessionId')}"


def _read_cmdline(pid: int) -> list[str]:
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.is_file():
        try:
            raw = proc_cmd.read_bytes()
            return [part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part]
        except OSError:
            return []
    # macOS / non-procfs fallback
    try:
        out = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "args="],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        ).strip()
        return out.split() if out else []
    except Exception:
        return []


def _is_our_broker_cmdline(cmdline: list[str], root: Path, port: int) -> bool:
    if not cmdline or "--serve" not in cmdline:
        return False
    has_broker = any(
        Path(arg).name == "broker.py" or arg == "connector.broker" for arg in cmdline
    )
    if not has_broker:
        return False

    def _arg(flag: str) -> Optional[str]:
        for idx, item in enumerate(cmdline):
            if item == flag and idx + 1 < len(cmdline):
                return cmdline[idx + 1]
            if item.startswith(flag + "="):
                return item[len(flag) + 1 :]
        return None

    r = _arg("--root")
    p = _arg("--port")
    if not r or not p:
        return False
    try:
        return Path(r).expanduser().resolve() == root.resolve() and int(p) == int(port)
    except (OSError, ValueError):
        return False


def read_broker_pid(root: Optional[str | Path] = None) -> Optional[dict]:
    path = pid_path(root)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("pid"), int):
            return data
    except (OSError, ValueError):
        pass
    return None


def stop_managed_broker(
    root: Optional[str | Path] = None,
    port: int = DEFAULT_PORT,
    timeout: float = 5.0,
) -> bool:
    """Stop the broker recorded in broker.pid only after verifying its cmdline matches root+port."""
    resolved_root = scope_token.connector_root(root)
    info = read_broker_pid(resolved_root)
    if not info:
        return False
    pid = int(info["pid"])
    if pid <= 1 or pid == os.getpid():
        return False
    cmdline = _read_cmdline(pid)
    if not _is_our_broker_cmdline(cmdline, resolved_root, port):
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pid_path(resolved_root).unlink(missing_ok=True)
        return True
    except PermissionError:
        return False

    deadline = time.monotonic() + max(0.2, timeout)
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            pid_path(resolved_root).unlink(missing_ok=True)
            return True
        time.sleep(0.05)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    pid_path(resolved_root).unlink(missing_ok=True)
    return True


@dataclass
class Binding:
    profile_id: str
    session_id: str
    browser_id: str
    tab_ids: list[int]
    active_tab_id: int

    @property
    def key(self) -> str:
        return scope_key(self.profile_id, self.session_id)

    def to_public(self) -> dict:
        return {
            "profileId": self.profile_id,
            "sessionId": self.session_id,
            "browserId": self.browser_id,
            "tabIds": list(self.tab_ids),
            "activeTabId": self.active_tab_id,
        }


@dataclass
class BrowserPeer:
    browser_id: str
    browser_name: str
    ext_version: str
    websocket: ws_proto.WebSocketConnection
    connected_at: float = field(default_factory=time.time)


@dataclass
class AgentPeer:
    agent_id: str
    profile_id: str
    process_id: str
    websocket: ws_proto.WebSocketConnection
    connected_at: float = field(default_factory=time.time)


@dataclass
class PendingAction:
    broker_id: str
    agent: AgentPeer
    agent_request_id: str
    browser: BrowserPeer
    scope: tuple[str, str]
    target_tab_id: int


@dataclass
class PendingQuery:
    broker_id: str
    browser: BrowserPeer
    browser_request_id: str
    agent: AgentPeer
    kind: str


class ConnectorBroker:
    """Multiplexed local broker routing agy scopes to paired Chrome profiles."""

    def __init__(
        self,
        *,
        root: Optional[str | Path] = None,
        app_data_dir: Optional[str | Path] = None,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        allow_non_extension_origin: bool = False,
    ) -> None:
        self.root = scope_token.connector_root(root)
        self.app_data_dir = app_data_dir
        self.host = require_loopback_host(host)
        self.port = int(port)
        self.allow_non_extension_origin = allow_non_extension_origin
        self.secret = scope_token.load_or_create_secret(self.root)

        self.browsers: dict[str, BrowserPeer] = {}
        self.agents: dict[str, AgentPeer] = {}
        self.bindings: dict[str, Binding] = {}
        self.preferred_browsers: dict[str, str] = {}
        self.pending_actions: dict[str, PendingAction] = {}
        self.pending_queries: dict[str, PendingQuery] = {}
        self._auth_limiter = AuthRateLimiter()
        self._unauth_sem = asyncio.Semaphore(MAX_UNAUTHENTICATED_CONNS)
        self._server: Optional[asyncio.AbstractServer] = None

        self._load_state()

    # -- persistence ---------------------------------------------------------

    def _load_state(self) -> None:
        path = state_path(self.root)
        if not path.is_file():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        prefs = raw.get("preferredBrowsers") if isinstance(raw, dict) else None
        if isinstance(prefs, dict):
            for key, bid in prefs.items():
                if isinstance(key, str) and isinstance(bid, str) and CLIENT_ID_RE.fullmatch(bid):
                    self.preferred_browsers[key] = bid

    def _save_state(self) -> None:
        try:
            scope_token.atomic_write_json(
                state_path(self.root),
                {
                    "protocol": PROTOCOL_VERSION,
                    "brokerVersion": BROKER_VERSION,
                    "preferredBrowsers": dict(self.preferred_browsers),
                },
                mode=0o600,
            )
        except OSError:
            pass

    # -- lifecycle -----------------------------------------------------------

    def _validate_origin(self, origin: str) -> bool:
        if not origin:
            return True
        if EXTENSION_ORIGIN_RE.fullmatch(origin):
            return True
        return self.allow_non_extension_origin

    async def start(self) -> int:
        self._server = await ws_proto.start_websocket_server(
            self._handle_connection,
            self.host,
            self.port,
            origin_validator=self._validate_origin,
            max_bytes=MAX_FRAME_BYTES,
        )
        sockets = self._server.sockets or []
        if sockets:
            self.port = int(sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        for peer in list(self.browsers.values()):
            await peer.websocket.close(1001, "broker stopping")
        for peer in list(self.agents.values()):
            await peer.websocket.close(1001, "broker stopping")
        self.browsers.clear()
        self.agents.clear()
        self.pending_actions.clear()
        self.pending_queries.clear()

    # -- public state snapshot -----------------------------------------------

    def broker_state_payload(self) -> dict:
        profiles = sorted({peer.profile_id for peer in self.agents.values()})
        browsers = [
            {
                "browserId": peer.browser_id,
                "browserName": peer.browser_name,
                "extVersion": peer.ext_version,
                "bindings": [
                    b.to_public()
                    for b in self.bindings.values()
                    if b.browser_id == peer.browser_id
                ],
            }
            for peer in sorted(self.browsers.values(), key=lambda p: p.connected_at)
        ]
        return {
            "protocol": PROTOCOL_VERSION,
            "brokerVersion": BROKER_VERSION,
            "browsers": browsers,
            "agentProfiles": profiles,
            "agentCount": len(self.agents),
            "bindings": [b.to_public() for b in self.bindings.values()],
        }

    async def _broadcast_state(self) -> None:
        msg = json.dumps({"type": "broker_state", "data": self.broker_state_payload()})
        for peer in list(self.browsers.values()):
            try:
                await peer.websocket.send_text(msg)
            except Exception:
                pass
        for peer in list(self.agents.values()):
            try:
                await peer.websocket.send_text(msg)
            except Exception:
                pass

    # -- connection & mutual HMAC handshake ----------------------------------

    async def _handle_connection(self, conn: ws_proto.WebSocketConnection) -> None:
        peer_info = conn.writer.get_extra_info("peername")
        peer_key = str(peer_info[0]) if isinstance(peer_info, tuple) and peer_info else "local"
        blocked, retry_after = self._auth_limiter.is_blocked(peer_key)
        if blocked:
            await self._deny(conn, f"too many failed pairing attempts; retry in {int(retry_after) + 1}s")
            return
        if self._unauth_sem.locked():
            await self._deny(conn, "too many pending connections")
            return

        nonce = secrets.token_hex(24)
        async with self._unauth_sem:
            try:
                await conn.send_text(
                    json.dumps(
                        {
                            "type": "challenge",
                            "nonce": nonce,
                            "protocol": PROTOCOL_VERSION,
                            "brokerVersion": BROKER_VERSION,
                        }
                    )
                )
                raw = await conn.recv_text(timeout=10.0)
            except Exception:
                return

            if len(raw) > MAX_TEXT_CHARS:
                return
            try:
                hello = json.loads(raw)
            except ValueError:
                self._auth_limiter.record_failure(peer_key)
                return
            if not isinstance(hello, dict) or hello.get("type") != "hello":
                self._auth_limiter.record_failure(peer_key)
                return

            role = str(hello.get("role") or "")
            if role not in {"browser", "agent"}:
                self._auth_limiter.record_failure(peer_key)
                await self._deny(conn, "invalid client role")
                return

            # Enforce origin/role separation: browsers must arrive from chrome-extension:// (unless
            # explicitly allowed in unit tests); agents must NOT carry a browser Origin header.
            if role == "browser":
                if not self.allow_non_extension_origin and not EXTENSION_ORIGIN_RE.fullmatch(conn.origin):
                    self._auth_limiter.record_failure(peer_key)
                    await self._deny(conn, "browser role requires a chrome-extension origin")
                    return
            else:
                if conn.origin:
                    self._auth_limiter.record_failure(peer_key)
                    await self._deny(conn, "agent role cannot supply a browser Origin")
                    return

            if hello.get("protocol") != PROTOCOL_VERSION:
                await self._deny(conn, f"protocol version {PROTOCOL_VERSION} is required")
                return

            peer_nonce = str(hello.get("nonce") or "")
            if not (16 <= len(peer_nonce) <= 512) or not CLIENT_ID_RE.fullmatch(peer_nonce):
                self._auth_limiter.record_failure(peer_key)
                await self._deny(conn, "invalid client nonce")
                return

            try:
                if role == "browser":
                    peer_id = clean_id(hello.get("browserId"), "browserId")
                else:
                    peer_id = clean_id(hello.get("agentId"), "agentId")
            except ValueError as exc:
                self._auth_limiter.record_failure(peer_key)
                await self._deny(conn, str(exc))
                return

            proof = str(hello.get("proof") or "")
            expected_proof = scope_token.hmac_hex(self.secret, f"{role}:{peer_id}:{nonce}")
            if not hmac.compare_digest(proof, expected_proof):
                self._auth_limiter.record_failure(peer_key)
                await self._deny(conn, "pairing code mismatch")
                return

            self._auth_limiter.record_success(peer_key)
            broker_proof = scope_token.hmac_hex(self.secret, f"broker:{role}:{peer_id}:{peer_nonce}")

        if role == "browser":
            browser_name = str(hello.get("browserName") or "Chrome").strip()[:120] or "Chrome"
            ext_version = str(hello.get("extVersion") or "").strip()[:40]
            peer = BrowserPeer(
                browser_id=peer_id,
                browser_name=browser_name,
                ext_version=ext_version,
                websocket=conn,
            )
            previous = self.browsers.get(peer_id)
            self.browsers[peer_id] = peer
            if previous is not None and previous is not peer:
                await self._fail_browser_pending(previous, "Chrome profile reconnected")
                await previous.websocket.close(1000, "replaced")
            try:
                await conn.send_text(
                    json.dumps(
                        {
                            "type": "paired",
                            "ok": True,
                            "protocol": PROTOCOL_VERSION,
                            "brokerVersion": BROKER_VERSION,
                            "browserId": peer.browser_id,
                            "browserName": peer.browser_name,
                            "proof": broker_proof,
                            "brokerState": self.broker_state_payload(),
                        }
                    )
                )
                await self._broadcast_state()
                await self._browser_loop(peer)
            finally:
                await self._drop_browser(peer)
        else:
            try:
                profile_id = clean_id(hello.get("profileId") or DEFAULT_PROFILE_ID, "profileId")
                process_id = clean_id(hello.get("processId") or peer_id, "processId")
            except ValueError as exc:
                await self._deny(conn, str(exc))
                return
            peer = AgentPeer(
                agent_id=peer_id,
                profile_id=profile_id,
                process_id=process_id,
                websocket=conn,
            )
            self.agents[peer_id] = peer
            try:
                await conn.send_text(
                    json.dumps(
                        {
                            "type": "paired",
                            "ok": True,
                            "protocol": PROTOCOL_VERSION,
                            "brokerVersion": BROKER_VERSION,
                            "agentId": peer.agent_id,
                            "profileId": peer.profile_id,
                            "proof": broker_proof,
                            "brokerState": self.broker_state_payload(),
                        }
                    )
                )
                await self._broadcast_state()
                await self._agent_loop(peer)
            finally:
                await self._drop_agent(peer)

    @staticmethod
    async def _deny(conn: ws_proto.WebSocketConnection, reason: str) -> None:
        try:
            await conn.send_text(json.dumps({"type": "pair_denied", "reason": reason}))
        except Exception:
            pass
        await conn.close(4003, reason)

    # -- browser loop & binding ownership ------------------------------------

    async def _browser_loop(self, peer: BrowserPeer) -> None:
        while True:
            try:
                raw = await peer.websocket.recv_text()
            except ws_proto.WebSocketError:
                break
            if len(raw) > MAX_TEXT_CHARS:
                break
            try:
                msg = json.loads(raw)
            except ValueError:
                break
            if not isinstance(msg, dict):
                continue
            await self._on_browser(peer, msg)

    def _parse_binding(self, peer: BrowserPeer, raw: dict) -> Optional[Binding]:
        try:
            profile_id = clean_id(raw.get("profileId") or DEFAULT_PROFILE_ID, "profileId")
            session_id = clean_id(raw.get("sessionId"), "sessionId")
        except ValueError:
            return None
        raw_tabs = raw.get("tabIds")
        if not isinstance(raw_tabs, list):
            return None
        tab_ids: list[int] = []
        for item in raw_tabs:
            if isinstance(item, int) and not isinstance(item, bool) and item >= 0 and item not in tab_ids:
                tab_ids.append(item)
            if len(tab_ids) >= MAX_TABS_PER_BINDING:
                break
        if not tab_ids:
            return None
        active = raw.get("activeTabId")
        active_tab_id = active if (isinstance(active, int) and not isinstance(active, bool) and active in tab_ids) else tab_ids[0]
        return Binding(
            profile_id=profile_id,
            session_id=session_id,
            browser_id=peer.browser_id,
            tab_ids=tab_ids,
            active_tab_id=active_tab_id,
        )

    async def _on_browser(self, peer: BrowserPeer, msg: dict) -> None:
        kind = str(msg.get("type") or "")
        if kind == "bye":
            await peer.websocket.close(1000, "bye")
            return
        if kind == "event":
            return
        if kind == "binding_sync":
            raw_list = msg.get("bindings")
            if not isinstance(raw_list, list):
                return
            # Remove stale bindings previously owned by this browser
            for key in [k for k, b in self.bindings.items() if b.browser_id == peer.browser_id]:
                self.bindings.pop(key, None)
            accepted = 0
            revoked: list[Binding] = []
            for item in raw_list:
                if accepted >= MAX_BINDINGS_PER_BROWSER or not isinstance(item, dict):
                    continue
                b = self._parse_binding(peer, item)
                if b is None:
                    continue
                existing = self.bindings.get(b.key)
                preferred = self.preferred_browsers.get(b.key)
                # Restoration only: never steal a scope currently owned by another live browser
                # or preferred for another browser.
                if existing is not None and existing.browser_id != peer.browser_id:
                    revoked.append(b)
                    continue
                if preferred and preferred != peer.browser_id and preferred in self.browsers:
                    revoked.append(b)
                    continue
                self.bindings[b.key] = b
                self.preferred_browsers.setdefault(b.key, peer.browser_id)
                accepted += 1
            self._save_state()
            for stale in revoked:
                await self._send_binding_revoked(peer, stale)
            await self._broadcast_state()
        elif kind == "binding_update":
            b = self._parse_binding(peer, msg)
            if b is None:
                return
            owned_count = sum(1 for item in self.bindings.values() if item.browser_id == peer.browser_id and item.key != b.key)
            if owned_count >= MAX_BINDINGS_PER_BROWSER:
                return
            previous = self.bindings.get(b.key)
            self.bindings[b.key] = b
            self.preferred_browsers[b.key] = peer.browser_id
            self._save_state()
            if previous is not None and previous.browser_id != peer.browser_id:
                old_browser = self.browsers.get(previous.browser_id)
                if old_browser is not None:
                    await self._send_binding_revoked(old_browser, previous)
            await self._broadcast_state()
        elif kind == "binding_remove":
            try:
                key = scope_key(msg.get("profileId") or DEFAULT_PROFILE_ID, msg.get("sessionId") or "")
            except ValueError:
                return
            existing = self.bindings.get(key)
            if existing is not None and existing.browser_id == peer.browser_id:
                self.bindings.pop(key, None)
                if self.preferred_browsers.get(key) == peer.browser_id:
                    self.preferred_browsers.pop(key, None)
                self._save_state()
                await self._broadcast_state()
        elif kind == "action_result":
            await self._finish_action(peer, msg)
        elif kind == "browser_query":
            await self._handle_browser_query(peer, msg)

    @staticmethod
    async def _send_binding_revoked(peer: BrowserPeer, binding: Binding) -> None:
        try:
            await peer.websocket.send_text(
                json.dumps(
                    {
                        "type": "binding_revoked",
                        "profileId": binding.profile_id,
                        "sessionId": binding.session_id,
                        "reason": "this conversation was attached in another Chrome profile",
                    }
                )
            )
        except Exception:
            pass

    # -- browser queries (companion session service) -------------------------

    async def _browser_query_error(self, peer: BrowserPeer, request_id: str, error: str) -> None:
        try:
            await peer.websocket.send_text(
                json.dumps(
                    {
                        "type": "browser_query_result",
                        "id": request_id,
                        "ok": False,
                        "error": str(error)[:300],
                    }
                )
            )
        except Exception:
            pass

    def _choose_agent(self, preferred_profile: str = "") -> Optional[AgentPeer]:
        if preferred_profile:
            for peer in self.agents.values():
                if peer.profile_id == preferred_profile:
                    return peer
        for peer in self.agents.values():
            return peer
        return None

    async def _handle_browser_query(self, peer: BrowserPeer, msg: dict) -> None:
        request_id = str(msg.get("id") or "").strip()[:120]
        if not request_id:
            return
        kind = str(msg.get("kind") or "")
        if kind != "list_sessions":
            await self._browser_query_error(peer, request_id, f"unsupported query: {kind}")
            return

        in_flight = sum(1 for item in self.pending_queries.values() if item.browser is peer)
        if in_flight >= MAX_PENDING_QUERIES_PER_BROWSER:
            await self._browser_query_error(peer, request_id, "too many pending queries; retry shortly")
            return

        try:
            limit = int(msg.get("limit") or sessions.MAX_SESSIONS)
        except (TypeError, ValueError):
            limit = sessions.MAX_SESSIONS
        limit = min(max(limit, 1), sessions.MAX_SESSIONS)

        preferred = str(msg.get("profileId") or "")
        if not CLIENT_ID_RE.fullmatch(preferred):
            preferred = ""

        agent = self._choose_agent(preferred)
        if agent is None:
            # Answer directly from local read-only agy conversation_summaries.db so the user can
            # inspect conversations and attach tabs even before any agy MCP client connects.
            result = await asyncio.to_thread(
                sessions.list_sessions, limit, app_data_dir=self.app_data_dir
            )
            payload: dict[str, Any] = {"type": "browser_query_result", "id": request_id}
            if result.get("ok"):
                payload["ok"] = True
                payload["data"] = result["data"]
            else:
                payload["ok"] = False
                payload["error"] = result.get("error", "could not list agy conversations")
            try:
                await peer.websocket.send_text(json.dumps(payload))
            except Exception:
                pass
            return

        broker_id = secrets.token_hex(16)
        pending = PendingQuery(broker_id, peer, request_id, agent, kind)
        self.pending_queries[broker_id] = pending
        try:
            await agent.websocket.send_text(
                json.dumps({"type": "agent_query", "id": broker_id, "kind": kind, "limit": limit})
            )
        except Exception:
            self.pending_queries.pop(broker_id, None)
            await self._browser_query_error(peer, request_id, "the agy companion disconnected")
            return
        asyncio.create_task(self._expire_query(broker_id, QUERY_TIMEOUT_SECONDS))

    async def _expire_query(self, broker_id: str, timeout: float) -> None:
        await asyncio.sleep(timeout)
        pending = self.pending_queries.pop(broker_id, None)
        if pending is not None and self.browsers.get(pending.browser.browser_id) is pending.browser:
            await self._browser_query_error(
                pending.browser, pending.browser_request_id, "the agy companion timed out"
            )

    async def _finish_query(self, peer: AgentPeer, msg: dict) -> None:
        broker_id = str(msg.get("id") or "")
        pending = self.pending_queries.get(broker_id)
        if pending is None or pending.agent is not peer:
            return
        self.pending_queries.pop(broker_id, None)
        if self.browsers.get(pending.browser.browser_id) is not pending.browser:
            return
        result: dict[str, Any] = {
            "type": "browser_query_result",
            "id": pending.browser_request_id,
        }
        data = msg.get("data")
        if msg.get("ok") is True and isinstance(data, (dict, list)):
            result["ok"] = True
            result["data"] = data
        else:
            result["ok"] = False
            result["error"] = str(msg.get("error") or "the agy companion returned no data")[:300]
        try:
            await pending.browser.websocket.send_text(json.dumps(result))
        except Exception:
            pass

    async def _fail_agent_queries(self, peer: AgentPeer, error: str) -> None:
        doomed = [item for item in self.pending_queries.values() if item.agent is peer]
        for pending in doomed:
            self.pending_queries.pop(pending.broker_id, None)
        for pending in doomed:
            if self.browsers.get(pending.browser.browser_id) is pending.browser:
                await self._browser_query_error(pending.browser, pending.browser_request_id, error)

    # -- agent loop & exact-scope action routing -----------------------------

    async def _agent_loop(self, peer: AgentPeer) -> None:
        while True:
            try:
                raw = await peer.websocket.recv_text()
            except ws_proto.WebSocketError:
                break
            if len(raw) > MAX_TEXT_CHARS:
                break
            try:
                msg = json.loads(raw)
            except ValueError:
                break
            if not isinstance(msg, dict):
                continue
            await self._on_agent(peer, msg)

    async def _agent_action_error(self, peer: AgentPeer, request_id: str, error: str) -> None:
        try:
            await peer.websocket.send_text(
                json.dumps(
                    {
                        "type": "action_result",
                        "id": request_id,
                        "ok": False,
                        "error": str(error)[:400],
                    }
                )
            )
        except Exception:
            pass

    async def _on_agent(self, peer: AgentPeer, msg: dict) -> None:
        kind = str(msg.get("type") or "")
        if kind == "bye":
            await peer.websocket.close(1000, "bye")
            return
        if kind == "ping":
            try:
                await peer.websocket.send_text(
                    json.dumps({"type": "pong", "id": msg.get("id"), "brokerState": self.broker_state_payload()})
                )
            except Exception:
                pass
            return
        if kind == "agent_query_result":
            await self._finish_query(peer, msg)
            return
        if kind != "action":
            return

        request_id = str(msg.get("id") or "").strip()[:120]
        if not request_id:
            return
        scope = msg.get("scope")
        if not isinstance(scope, dict):
            await self._agent_action_error(peer, request_id, "missing conversation scope")
            return
        try:
            profile_id = clean_id(scope.get("profileId") or DEFAULT_PROFILE_ID, "profileId")
            session_id = clean_id(scope.get("sessionId"), "sessionId")
        except ValueError as exc:
            await self._agent_action_error(peer, request_id, str(exc))
            return

        action = msg.get("action")
        if not isinstance(action, dict) or not str(action.get("kind") or ""):
            await self._agent_action_error(peer, request_id, "invalid action payload")
            return

        key = scope_key(profile_id, session_id)
        binding = self.bindings.get(key)
        if binding is None:
            await self._agent_action_error(
                peer,
                request_id,
                f"no Chrome tab is attached to agy conversation {session_id}; open the Agy Connector side panel in Chrome and attach a tab",
            )
            return

        browser = self.browsers.get(binding.browser_id)
        if browser is None:
            await self._agent_action_error(
                peer,
                request_id,
                "the Chrome profile bound to this conversation is not connected",
            )
            return

        broker_id = secrets.token_hex(16)
        pending = PendingAction(
            broker_id=broker_id,
            agent=peer,
            agent_request_id=request_id,
            browser=browser,
            scope=(profile_id, session_id),
            target_tab_id=binding.active_tab_id,
        )
        self.pending_actions[broker_id] = pending
        try:
            await browser.websocket.send_text(
                json.dumps(
                    {
                        "type": "action",
                        "id": broker_id,
                        "scope": {"profileId": profile_id, "sessionId": session_id},
                        "targetTabId": binding.active_tab_id,
                        "action": action,
                    }
                )
            )
        except Exception:
            self.pending_actions.pop(broker_id, None)
            await self._agent_action_error(peer, request_id, "the bound Chrome profile disconnected")
            return

        try:
            timeout = float(msg.get("timeout") or 30.0)
        except (TypeError, ValueError):
            timeout = 30.0
        timeout = min(max(timeout, 2.0), ACTION_TIMEOUT_MAX)
        asyncio.create_task(self._expire_action(broker_id, timeout))

    async def _expire_action(self, broker_id: str, timeout: float) -> None:
        await asyncio.sleep(timeout)
        pending = self.pending_actions.pop(broker_id, None)
        if pending is not None and self.agents.get(pending.agent.agent_id) is pending.agent:
            await self._agent_action_error(
                pending.agent, pending.agent_request_id, "browser action timed out"
            )

    async def _finish_action(self, peer: BrowserPeer, msg: dict) -> None:
        broker_id = str(msg.get("id") or "")
        pending = self.pending_actions.get(broker_id)
        if pending is None or pending.browser is not peer:
            return
        self.pending_actions.pop(broker_id, None)
        if self.agents.get(pending.agent.agent_id) is not pending.agent:
            return
        payload: dict[str, Any] = {
            "type": "action_result",
            "id": pending.agent_request_id,
            "ok": msg.get("ok") is True,
        }
        if payload["ok"]:
            payload["data"] = msg.get("data")
        else:
            payload["error"] = str(msg.get("error") or "browser action failed")[:400]
        try:
            await pending.agent.websocket.send_text(json.dumps(payload))
        except Exception:
            pass

    async def _fail_browser_pending(self, peer: BrowserPeer, error: str) -> None:
        doomed = [item for item in self.pending_actions.values() if item.browser is peer]
        for pending in doomed:
            self.pending_actions.pop(pending.broker_id, None)
        for pending in doomed:
            if self.agents.get(pending.agent.agent_id) is pending.agent:
                await self._agent_action_error(pending.agent, pending.agent_request_id, error)

    async def _drop_browser(self, peer: BrowserPeer) -> None:
        if self.browsers.get(peer.browser_id) is not peer:
            return
        self.browsers.pop(peer.browser_id, None)
        for key in [k for k, b in self.bindings.items() if b.browser_id == peer.browser_id]:
            self.bindings.pop(key, None)
        for qid in [k for k, q in self.pending_queries.items() if q.browser is peer]:
            self.pending_queries.pop(qid, None)
        await self._fail_browser_pending(peer, "the bound Chrome instance disconnected")
        await self._broadcast_state()

    async def _drop_agent(self, peer: AgentPeer) -> None:
        if self.agents.get(peer.agent_id) is not peer:
            return
        self.agents.pop(peer.agent_id, None)
        for aid in [k for k, a in self.pending_actions.items() if a.agent is peer]:
            self.pending_actions.pop(aid, None)
        await self._fail_agent_queries(peer, "the agy companion disconnected")
        await self._broadcast_state()


async def _serve_forever(args: argparse.Namespace) -> int:
    root = scope_token.connector_root(args.root)
    broker = ConnectorBroker(
        root=root,
        app_data_dir=args.app_data_dir,
        host=args.host,
        port=args.port,
    )
    try:
        bound_port = await broker.start()
    except OSError as exc:
        print(f"agy-connector broker failed to bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    scope_token.atomic_write_json(
        pid_path(root),
        {
            "pid": os.getpid(),
            "host": broker.host,
            "port": bound_port,
            "version": BROKER_VERSION,
            "protocol": PROTOCOL_VERSION,
            "startedAt": int(time.time()),
        },
        mode=0o600,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    print(
        f"agy-connector broker v{BROKER_VERSION} listening on ws://{broker.host}:{bound_port}",
        flush=True,
    )
    try:
        await stop_event.wait()
    finally:
        await broker.stop()
        try:
            info = read_broker_pid(root)
            if info and info.get("pid") == os.getpid():
                pid_path(root).unlink(missing_ok=True)
        except OSError:
            pass
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Agy Connector loopback broker")
    parser.add_argument("--serve", action="store_true", help="Run the loopback broker")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=int(os.environ.get("AGY_CONNECTOR_PORT", DEFAULT_PORT)))
    parser.add_argument("--root", default=None, help="Override state directory")
    parser.add_argument("--app-data-dir", default=None, help="Override agy app data directory")
    args = parser.parse_args(argv)
    if not args.serve:
        parser.print_help()
        return 2
    return asyncio.run(_serve_forever(args))


if __name__ == "__main__":
    raise SystemExit(main())
