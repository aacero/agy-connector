"""Minimal, strict RFC 6455 WebSocket server and client over asyncio (Python stdlib only).

Supports:
- Loopback HTTP/1.1 Upgrade handshake with Origin validation and Sec-WebSocket-Accept verification
- Masked client->server frames (required by RFC 6455) and unmasked server->client frames
- Fragmented UTF-8 text frames (FIN/continuation), Ping->Pong, Pong, and Close frames
- Strict max-frame-size bounding BEFORE reading frame payloads
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import secrets
import struct
from typing import Awaitable, Callable, Optional

WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
MAX_HTTP_HEADER_BYTES = 16 * 1024
HANDSHAKE_TIMEOUT = 10.0

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


class WebSocketError(Exception):
    """Protocol or handshake error."""


class WebSocketClosed(WebSocketError):
    """Peer closed the WebSocket connection cleanly or abruptly."""

    def __init__(self, code: int = 1000, reason: str = "") -> None:
        self.code = code
        self.reason = reason
        super().__init__(reason or f"WebSocket closed ({code})")


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    """Fast pure-stdlib RFC 6455 frame masking using big-int XOR (avoids per-byte Python loops)."""
    n = len(data)
    if not n:
        return b""
    full_mask = (mask * ((n // 4) + 1))[:n]
    return (
        int.from_bytes(data, "big") ^ int.from_bytes(full_mask, "big")
    ).to_bytes(n, "big")


def _compute_accept(key: str) -> str:
    digest = hashlib.sha1((key.strip() + WS_MAGIC).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


class WebSocketConnection:
    """Asyncio RFC 6455 connection supporting send_text / recv_text / close."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        is_server: bool,
        origin: str = "",
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.is_server = is_server
        self.origin = origin
        self.max_bytes = max_bytes
        self.closed = False
        self._write_lock = asyncio.Lock()

    async def _write_frame(self, opcode: int, payload: bytes) -> None:
        if self.closed:
            raise WebSocketClosed(1006, "connection is closed")
        length = len(payload)
        mask_bit = 0x00 if self.is_server else 0x80
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        if length < 126:
            header.append(mask_bit | length)
        elif length < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", length))

        if self.is_server:
            frame = bytes(header) + payload
        else:
            mask = os.urandom(4)
            frame = bytes(header) + mask + _xor_mask(payload, mask)

        async with self._write_lock:
            if self.closed:
                raise WebSocketClosed(1006, "connection is closed")
            try:
                self.writer.write(frame)
                await self.writer.drain()
            except (OSError, ConnectionError) as exc:
                self.closed = True
                raise WebSocketClosed(1006, str(exc)) from exc

    async def send_text(self, text: str) -> None:
        data = text.encode("utf-8")
        if len(data) > self.max_bytes:
            raise WebSocketError("outgoing frame exceeds max_bytes")
        await self._write_frame(OP_TEXT, data)

    async def send_ping(self, payload: bytes = b"") -> None:
        await self._write_frame(OP_PING, payload[:125])

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        try:
            body = struct.pack("!H", code) + reason.encode("utf-8")[:120]
            await self._write_frame(OP_CLOSE, body)
        except Exception:
            pass
        self.closed = True
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass

    async def _read_exact(self, n: int) -> bytes:
        try:
            return await self.reader.readexactly(n)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF") from exc

    async def _read_frame(self) -> tuple[bool, int, bytes]:
        head = await self._read_exact(2)
        b1, b2 = head[0], head[1]
        if b1 & 0x70:
            await self.close(1002, "unexpected RSV bits")
            raise WebSocketError("unexpected RSV bits")
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F

        # RFC 6455 section 5.1: client->server frames MUST be masked; server->client MUST NOT.
        if self.is_server and not masked:
            await self.close(1002, "client frame must be masked")
            raise WebSocketError("unmasked client frame")
        if not self.is_server and masked:
            await self.close(1002, "server frame must not be masked")
            raise WebSocketError("masked server frame")

        if length == 126:
            length = struct.unpack("!H", await self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await self._read_exact(8))[0]

        if opcode >= 0x8:
            if not fin or length > 125:
                await self.close(1002, "invalid control frame")
                raise WebSocketError("invalid control frame")
        elif length > self.max_bytes:
            await self.close(1009, "message too big")
            raise WebSocketError("frame exceeds max_bytes")

        mask = await self._read_exact(4) if masked else b""
        payload = await self._read_exact(length) if length else b""
        if masked:
            payload = _xor_mask(payload, mask)
        return fin, opcode, payload

    async def recv_text(self, timeout: Optional[float] = None) -> str:
        async def _loop() -> str:
            chunks: list[bytes] = []
            total = 0
            in_fragment = False
            while True:
                fin, opcode, payload = await self._read_frame()
                if opcode == OP_PING:
                    await self._write_frame(OP_PONG, payload)
                    continue
                if opcode == OP_PONG:
                    continue
                if opcode == OP_CLOSE:
                    code = 1000
                    reason = ""
                    if len(payload) >= 2:
                        code = struct.unpack("!H", payload[:2])[0]
                        reason = payload[2:].decode("utf-8", errors="replace")
                    await self.close(code, reason)
                    raise WebSocketClosed(code, reason)
                if opcode == OP_BINARY:
                    await self.close(1003, "binary frames not supported")
                    raise WebSocketError("binary frames not supported")
                if opcode == OP_TEXT:
                    if in_fragment:
                        await self.close(1002, "unexpected text frame inside fragment")
                        raise WebSocketError("unexpected text frame inside fragment")
                    total = len(payload)
                    if total > self.max_bytes:
                        await self.close(1009, "message too big")
                        raise WebSocketError("message exceeds max_bytes")
                    if fin:
                        try:
                            return payload.decode("utf-8")
                        except UnicodeDecodeError as exc:
                            await self.close(1007, "invalid UTF-8")
                            raise WebSocketError("invalid UTF-8") from exc
                    chunks = [payload]
                    in_fragment = True
                elif opcode == OP_CONT:
                    if not in_fragment:
                        await self.close(1002, "unexpected continuation frame")
                        raise WebSocketError("unexpected continuation frame")
                    total += len(payload)
                    if total > self.max_bytes:
                        await self.close(1009, "message too big")
                        raise WebSocketError("message exceeds max_bytes")
                    chunks.append(payload)
                    if fin:
                        raw = b"".join(chunks)
                        try:
                            return raw.decode("utf-8")
                        except UnicodeDecodeError as exc:
                            await self.close(1007, "invalid UTF-8")
                            raise WebSocketError("invalid UTF-8") from exc
                else:
                    await self.close(1002, f"unsupported opcode {opcode}")
                    raise WebSocketError(f"unsupported opcode {opcode}")

        if timeout is not None:
            return await asyncio.wait_for(_loop(), timeout=timeout)
        return await _loop()


async def _read_http_headers(reader: asyncio.StreamReader) -> tuple[str, dict[str, str]]:
    lines: list[str] = []
    total = 0
    while True:
        line = await reader.readline()
        if not line:
            raise WebSocketClosed(1006, "EOF during handshake")
        total += len(line)
        if total > MAX_HTTP_HEADER_BYTES:
            raise WebSocketError("HTTP headers exceed maximum length")
        if line in (b"\r\n", b"\n"):
            break
        lines.append(line.rstrip(b"\r\n").decode("iso-8859-1"))
    if not lines:
        raise WebSocketError("empty HTTP request")
    first_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key in headers:
            headers[key] = headers[key] + ", " + val
        else:
            headers[key] = val
    return first_line, headers


async def _send_http_error(writer: asyncio.StreamWriter, status: str, body: str) -> None:
    payload = body.encode("utf-8")
    resp = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + payload
    try:
        writer.write(resp)
        await writer.drain()
    except Exception:
        pass
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


async def start_websocket_server(
    handler: Callable[[WebSocketConnection], Awaitable[None]],
    host: str,
    port: int,
    *,
    origin_validator: Optional[Callable[[str], bool]] = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> asyncio.AbstractServer:
    """Start an RFC 6455 WebSocket server bound to *host*:*port*."""

    async def _accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            first_line, headers = await asyncio.wait_for(
                _read_http_headers(reader), timeout=HANDSHAKE_TIMEOUT
            )
        except Exception:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        parts = first_line.split(" ")
        if len(parts) < 3 or parts[0].upper() != "GET":
            await _send_http_error(writer, "400 Bad Request", "Expected GET")
            return

        upgrade = headers.get("upgrade", "").lower()
        connection = headers.get("connection", "").lower()
        version = headers.get("sec-websocket-version", "")
        ws_key = headers.get("sec-websocket-key", "")
        origin = headers.get("origin", "")

        if upgrade != "websocket" or "upgrade" not in connection or version != "13" or not ws_key:
            await _send_http_error(writer, "400 Bad Request", "Invalid WebSocket upgrade headers")
            return

        if origin_validator is not None and not origin_validator(origin):
            await _send_http_error(writer, "403 Forbidden", "Origin not allowed")
            return

        accept_key = _compute_accept(ws_key)
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_key}\r\n\r\n"
        ).encode("ascii")
        try:
            writer.write(response)
            await writer.drain()
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return

        conn = WebSocketConnection(
            reader, writer, is_server=True, origin=origin, max_bytes=max_bytes
        )
        try:
            await handler(conn)
        finally:
            await conn.close()

    return await asyncio.start_server(_accept, host=host, port=port)


async def connect_websocket(
    host: str,
    port: int,
    path: str = "/",
    *,
    origin: Optional[str] = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = HANDSHAKE_TIMEOUT,
) -> WebSocketConnection:
    """Connect as an RFC 6455 WebSocket client to ws://*host*:*port**path*."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=timeout
    )
    try:
        raw_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        expected_accept = _compute_accept(raw_key)
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {raw_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if origin:
            req_lines.append(f"Origin: {origin}")
        req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        first_line, headers = await asyncio.wait_for(
            _read_http_headers(reader), timeout=timeout
        )
        status_parts = first_line.split(" ", 2)
        if len(status_parts) < 2 or status_parts[1] != "101":
            raise WebSocketError(f"WebSocket upgrade rejected: {first_line}")
        if headers.get("sec-websocket-accept", "") != expected_accept:
            raise WebSocketError("Invalid Sec-WebSocket-Accept header")
        return WebSocketConnection(
            reader, writer, is_server=False, origin=origin or "", max_bytes=max_bytes
        )
    except BaseException:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        raise
