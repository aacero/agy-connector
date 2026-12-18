#!/usr/bin/env python3
"""Command-line utility for managing Agy Connector credentials, broker, and sessions."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Optional

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from connector import DEFAULT_HOST, DEFAULT_PORT, PROTOCOL_VERSION, VERSION
from connector import bridge_client, broker, scope_token, sessions


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="agy-connector", description="Agy Connector companion CLI")
    parser.add_argument("--root", default=os.environ.get("AGY_CONNECTOR_HOME"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("AGY_CONNECTOR_PORT", DEFAULT_PORT)))
    parser.add_argument("--host", default=DEFAULT_HOST)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("pairing-code", help="Print the local pairing code (creating it if needed)")
    sub.add_parser("rotate-secret", help="Rotate the local pairing code and restart the broker")
    sub.add_parser("status", help="Show broker and connected browser status")

    p_sess = sub.add_parser("sessions", help="List discovered agy CLI conversations")
    p_sess.add_argument("--limit", type=int, default=20)

    p_broker = sub.add_parser("broker", help="Manage the detached local broker")
    p_broker.add_argument("action", choices=["start", "stop", "restart", "status"])

    args = parser.parse_args(argv)
    root = scope_token.connector_root(args.root)

    if args.cmd == "pairing-code":
        print(scope_token.load_or_create_secret(root))
        return 0

    if args.cmd == "rotate-secret":
        code = scope_token.rotate_secret(root)
        broker.stop_managed_broker(root, args.port)
        bridge_client.ensure_broker_running(root=root, host=args.host, port=args.port)
        print(code)
        return 0

    if args.cmd == "sessions":
        print(json.dumps(sessions.list_sessions(args.limit), indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "broker":
        if args.action == "stop":
            stopped = broker.stop_managed_broker(root, args.port)
            print("stopped" if stopped else "not running")
            return 0
        if args.action == "restart":
            broker.stop_managed_broker(root, args.port)
            ok = bridge_client.ensure_broker_running(root=root, host=args.host, port=args.port)
            print(f"broker listening on ws://{args.host}:{args.port}" if ok else "failed to start broker")
            return 0 if ok else 1
        if args.action == "start":
            ok = bridge_client.ensure_broker_running(root=root, host=args.host, port=args.port)
            print(f"broker listening on ws://{args.host}:{args.port}" if ok else "failed to start broker")
            return 0 if ok else 1
        if args.action == "status":
            info = broker.read_broker_pid(root)
            listening = bridge_client._port_in_use(args.host, args.port)
            print(
                json.dumps(
                    {
                        "listening": listening,
                        "url": f"ws://{args.host}:{args.port}",
                        "version": VERSION,
                        "protocol": PROTOCOL_VERSION,
                        "pidFile": info,
                    },
                    indent=2,
                )
            )
            return 0 if listening else 1

    if args.cmd == "status":
        client = bridge_client.BridgeClient(
            root=root,
            host=args.host,
            port=args.port,
            auto_start_broker=False,
        )
        client.start(wait=3.0)
        try:
            print(json.dumps(client.refresh_status(), indent=2, ensure_ascii=False))
            return 0 if client.connected else 1
        finally:
            client.stop()

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
