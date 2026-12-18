"""End-to-end test for scripts/install.sh and scripts/uninstall.sh in an isolated sandbox."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class InstallerScriptTest(unittest.TestCase):
    def test_install_runs_broker_and_uninstall_cleans_up(self) -> None:
        port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = dict(os.environ)
            env.update(
                {
                    "AGY_PLUGINS_DIR": str(base / "plugins"),
                    "AGY_BIN_DIR": str(base / "bin"),
                    "AGY_CONNECTOR_HOME": str(base / "state"),
                    "AGY_CONNECTOR_PORT": str(port),
                }
            )
            try:
                inst = subprocess.run(
                    [str(REPO_ROOT / "scripts" / "install.sh")],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=20,
                )
                self.assertIn(f"ws://127.0.0.1:{port}", inst.stdout)
                self.assertIn("Pairing code:", inst.stdout)

                creds = base / "state" / "credentials.json"
                self.assertTrue(creds.is_file())
                self.assertEqual(stat.S_IMODE(os.stat(creds).st_mode), 0o600)

                cli = base / "bin" / "agy-connector"
                self.assertTrue(cli.is_file())

                # Verify broker is live via CLI
                status = subprocess.run(
                    [str(cli), "status"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=10,
                )
                data = json.loads(status.stdout)
                self.assertTrue(data["connected"])
                self.assertEqual(data["brokerUrl"], f"ws://127.0.0.1:{port}")

                # Re-installing preserves existing pairing code
                code_before = json.loads(creds.read_text())["pairingCode"]
                subprocess.run(
                    [str(REPO_ROOT / "scripts" / "install.sh")],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=20,
                )
                code_after = json.loads(creds.read_text())["pairingCode"]
                self.assertEqual(code_before, code_after)
            finally:
                subprocess.run(
                    [str(REPO_ROOT / "scripts" / "uninstall.sh"), "--purge"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )

            self.assertFalse((base / "plugins" / "agy-connector").exists())
            self.assertFalse((base / "bin" / "agy-connector").exists())
            self.assertFalse((base / "state").exists())


if __name__ == "__main__":
    unittest.main()
