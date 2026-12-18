#!/usr/bin/env python3
"""Run all Agy Connector unit, integration, installer, plugin validation, and optional E2E gates."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run(label: str, cmd: list[str]) -> None:
    print(f"\n==> {label}: {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Agy Connector test suite")
    parser.add_argument("--e2e", action="store_true", help="Also run live headless Chromium E2E test")
    args = parser.parse_args()

    _run(
        "Python unit & integration tests",
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
    )
    _run("JavaScript extension tests", ["node", "--test", "tests/extension.test.mjs"])
    if shutil.which("agy"):
        _run(
            "agy plugin strict validation",
            ["agy", "plugin", "validate", "--strict", str(REPO_ROOT / "agy-plugin")],
        )
    if args.e2e:
        _run(
            "Headless Chromium live extension E2E",
            [sys.executable, str(REPO_ROOT / "tests" / "e2e_chromium.py")],
        )
    print("\nALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
