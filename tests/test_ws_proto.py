"""Unit tests for pure-stdlib RFC 6455 WebSocket transport (ws_proto.py)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agy-plugin"))

from connector import ws_proto


class WebSocketProtoTest(unittest.IsolatedAsyncioTestCase):
    async def test_echo_and_large_payload(self) -> None:
        async def handler(conn: ws_proto.WebSocketConnection) -> None:
            while True:
                try:
                    msg = await conn.recv_text()
                except ws_proto.WebSocketClosed:
                    break
                await conn.send_text(f"echo:{msg}")

        server = await ws_proto.start_websocket_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            client = await ws_proto.connect_websocket("127.0.0.1", port)
            try:
                await client.send_text("hello agy")
                self.assertEqual(await client.recv_text(timeout=3.0), "echo:hello agy")

                # > 65535 bytes exercises 64-bit payload length header
                big = "A" * 70_000
                await client.send_text(big)
                self.assertEqual(await client.recv_text(timeout=3.0), f"echo:{big}")
            finally:
                await client.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_origin_validator_rejects_web_origin(self) -> None:
        async def handler(conn: ws_proto.WebSocketConnection) -> None:
            await conn.close()

        server = await ws_proto.start_websocket_server(
            handler,
            "127.0.0.1",
            0,
            origin_validator=lambda o: o == "" or o.startswith("chrome-extension://"),
        )
        port = server.sockets[0].getsockname()[1]
        try:
            with self.assertRaises(ws_proto.WebSocketError):
                await ws_proto.connect_websocket("127.0.0.1", port, origin="https://evil.example")

            client = await ws_proto.connect_websocket(
                "127.0.0.1", port, origin="chrome-extension://" + "a" * 32
            )
            await client.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_ping_pong_and_max_bytes(self) -> None:
        async def handler(conn: ws_proto.WebSocketConnection) -> None:
            await conn.send_ping(b"hi")
            msg = await conn.recv_text(timeout=3.0)
            await conn.send_text(msg.upper())

        server = await ws_proto.start_websocket_server(handler, "127.0.0.1", 0, max_bytes=1024)
        port = server.sockets[0].getsockname()[1]
        try:
            client = await ws_proto.connect_websocket("127.0.0.1", port, max_bytes=1024)
            try:
                await client.send_text("ping-test")
                self.assertEqual(await client.recv_text(timeout=3.0), "PING-TEST")
                with self.assertRaises(ws_proto.WebSocketError):
                    await client.send_text("x" * 2048)
            finally:
                await client.close()
        finally:
            server.close()
            await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
