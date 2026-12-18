"""Unit tests for read-only agy conversation discovery (sessions.py)."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agy-plugin"))

from connector import sessions


def _create_mock_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        """
        CREATE TABLE conversation_summaries (
            conversation_id text PRIMARY KEY,
            title text NOT NULL DEFAULT "",
            preview text NOT NULL DEFAULT "",
            step_count integer NOT NULL DEFAULT 0,
            last_modified_time datetime NOT NULL,
            workspace_uris text NOT NULL,
            status text NOT NULL DEFAULT "",
            source text NOT NULL DEFAULT "",
            project_id text NOT NULL DEFAULT "",
            agent_name text NOT NULL DEFAULT "",
            parent_conversation_id text NOT NULL DEFAULT "",
            nesting_depth integer NOT NULL DEFAULT 0,
            not_fully_idle numeric NOT NULL DEFAULT false,
            killed numeric NOT NULL DEFAULT false
        )
        """
    )
    rows = [
        (
            "conv-active",
            "Build Agy Connector",
            "prompt text",
            12,
            "2026-12-18 21:05:00.123456789+00:00",
            '["file:///home/secretuser/Projects/agy-connector"]',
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
            "conv-idle",
            "",
            "Fallback preview title for untitled chat",
            3,
            "2026-12-18 20:00:00+00:00",
            '["file:///home/secretuser/src/demo-app"]',
            "CASCADE_RUN_STATUS_IDLE",
            "",
            "default-cli-project",
            "",
            "",
            0,
            0,
            0,
        ),
        (
            "conv-subagent",
            "Hidden subagent",
            "",
            2,
            "2026-12-18 21:06:00+00:00",
            '["file:///home/secretuser/Projects/agy-connector"]',
            "CASCADE_RUN_STATUS_IDLE",
            "",
            "default-cli-project",
            "",
            "conv-active",
            1,
            0,
            0,
        ),
        (
            "conv-killed",
            "Deleted chat",
            "",
            1,
            "2026-12-18 21:07:00+00:00",
            '["file:///home/secretuser/Projects/agy-connector"]',
            "CASCADE_RUN_STATUS_IDLE",
            "",
            "default-cli-project",
            "",
            "",
            0,
            0,
            1,
        ),
    ]
    conn.executemany(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    conn.close()


class SessionsDiscoveryTest(unittest.TestCase):
    def test_lists_top_level_and_redacts_full_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "conversation_summaries.db"
            _create_mock_db(db)
            res = sessions.list_sessions(20, app_data_dir=tmp)
            self.assertTrue(res["ok"])
            items = res["data"]["sessions"]
            self.assertEqual([s["id"] for s in items], ["conv-active", "conv-idle"])

            active = items[0]
            self.assertEqual(active["title"], "Build Agy Connector")
            self.assertEqual(active["workspace"], "agy-connector")
            self.assertNotIn("secretuser", str(active))
            self.assertTrue(active["is_active"])
            self.assertEqual(active["status"], "running")
            self.assertIsInstance(active["last_active"], float)

            idle = items[1]
            self.assertEqual(idle["title"], "Fallback preview title for untitled chat")
            self.assertEqual(idle["workspace"], "demo-app")
            self.assertFalse(idle["is_active"])

    def test_missing_db_returns_empty_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = sessions.list_sessions(10, app_data_dir=tmp)
            self.assertTrue(res["ok"])
            self.assertEqual(res["data"]["sessions"], [])


if __name__ == "__main__":
    unittest.main()
