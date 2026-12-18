"""Read-only agy CLI conversation discovery for the Chrome side panel.

Reads ~/.gemini/antigravity-cli/conversation_summaries.db in read-only mode and projects
each top-level conversation down to the minimal display fields needed by the side panel
(never full filesystem paths, message bodies, or transcripts).
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlparse

from . import DEFAULT_PROFILE_ID

MAX_SESSIONS = 200
MAX_TEXT = 200
MAX_ERROR = 300


def agy_app_data_dir(app_data_dir: Optional[str | Path] = None) -> Path:
    raw = (
        app_data_dir
        or os.environ.get("AGY_APP_DATA_DIR")
        or os.environ.get("ANTIGRAVITY_APP_DATA_DIR")
    )
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".gemini" / "antigravity-cli").resolve()


def summaries_db_path(app_data_dir: Optional[str | Path] = None) -> Path:
    return agy_app_data_dir(app_data_dir) / "conversation_summaries.db"


def _text(value: Any, limit: int = MAX_TEXT) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return " ".join(text.split())[:limit]


def _parse_timestamp(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    # SQLite stores Go/RFC3339 timestamps such as "2026-12-18 21:00:07.623364629+00:00"
    # Truncate sub-microsecond nanoseconds if present so datetime.fromisoformat works across Python 3.10+.
    normalized = raw.replace(" ", "T", 1)
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(normalized).timestamp()
    except ValueError:
        pass
    # Fallback: trim fractional seconds to 6 digits
    try:
        dot = normalized.find(".")
        if dot != -1:
            tz_idx = max(normalized.find("+", dot), normalized.find("-", dot))
            if tz_idx != -1:
                frac = normalized[dot + 1 : tz_idx][:6]
                normalized = normalized[: dot + 1] + frac + normalized[tz_idx:]
            else:
                frac = normalized[dot + 1 :][:6]
                normalized = normalized[: dot + 1] + frac
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _workspace_basename(workspace_uris: Any) -> Optional[str]:
    """Extract only the final folder name from workspace_uris so full local paths stay private."""
    uris: list[str] = []
    if isinstance(workspace_uris, str) and workspace_uris.strip():
        try:
            parsed = json.loads(workspace_uris)
            if isinstance(parsed, list):
                uris = [str(item) for item in parsed if item]
        except ValueError:
            uris = [workspace_uris.strip()]
    elif isinstance(workspace_uris, list):
        uris = [str(item) for item in workspace_uris if item]

    for uri in uris:
        try:
            path_str = unquote(urlparse(uri).path) if "://" in uri else uri
            name = Path(path_str.rstrip("/\\")).name
            if name:
                return _text(name, 80)
        except Exception:
            continue
    return None


def project_session(row: Any) -> Optional[dict]:
    """Return the minimal panel-facing view of one agy conversation row."""
    if not isinstance(row, dict):
        return None
    conv_id = _text(row.get("id") or row.get("conversation_id"), 160)
    if not conv_id:
        return None

    title = _text(row.get("title")) or _text(row.get("preview"), 80) or f"Conversation {conv_id[:8]}"
    raw_status = str(row.get("status") or "").upper()
    is_running = (
        bool(row.get("is_active"))
        or bool(row.get("not_fully_idle"))
        or raw_status in {"CASCADE_RUN_STATUS_RUNNING", "RUN_STATE_RUNNING", "RUNNING"}
    )
    workspace = _text(row.get("workspace"), 80) or _workspace_basename(row.get("workspace_uris"))
    last_active = _parse_timestamp(row.get("last_active") or row.get("last_modified_time"))

    return {
        "id": conv_id,
        "profile": _text(row.get("profile"), 80) or DEFAULT_PROFILE_ID,
        "title": title,
        "workspace": workspace,
        "status": "running" if is_running else "idle",
        "is_active": is_running,
        "last_active": last_active,
    }


def project_sessions(rows: Iterable[Any], limit: int = MAX_SESSIONS) -> list[dict]:
    cap = min(max(int(limit), 1), MAX_SESSIONS)
    projected: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        item = project_session(row)
        if item is None or item["id"] in seen:
            continue
        seen.add(item["id"])
        projected.append(item)
        if len(projected) >= cap:
            break
    return projected


def read_summaries_db(
    limit: int = MAX_SESSIONS,
    *,
    db_path: Optional[Path] = None,
    include_children: bool = False,
) -> list[dict]:
    """Read top-level agy conversations from conversation_summaries.db (strictly read-only)."""
    path = db_path or summaries_db_path()
    if not path.is_file():
        return []
    cap = min(max(int(limit), 1), MAX_SESSIONS)

    uri = f"file:{path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        conn.row_factory = sqlite3.Row
        where = "WHERE killed = 0" if include_children else "WHERE killed = 0 AND parent_conversation_id = ''"
        query = (
            "SELECT conversation_id, title, preview, last_modified_time, workspace_uris, "
            "status, project_id, not_fully_idle "
            f"FROM conversation_summaries {where} "
            "ORDER BY last_modified_time DESC LIMIT ?"
        )
        rows = conn.execute(query, (cap,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_sessions(
    limit: int = MAX_SESSIONS,
    *,
    db_path: Optional[Path] = None,
    app_data_dir: Optional[str | Path] = None,
) -> dict:
    """Return {'ok': True, 'data': {'sessions': [...], 'source': 'agy-db'}} or {'ok': False, 'error': ...}."""
    try:
        cap = min(max(int(limit), 1), MAX_SESSIONS)
    except (TypeError, ValueError):
        cap = MAX_SESSIONS

    target_db = db_path or summaries_db_path(app_data_dir)
    if not target_db.is_file():
        return {
            "ok": True,
            "data": {"sessions": [], "source": "agy-db", "note": "no agy conversation database found yet"},
        }
    try:
        rows = read_summaries_db(cap, db_path=target_db)
        return {
            "ok": True,
            "data": {"sessions": project_sessions(rows, cap), "source": "agy-db"},
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"could not read agy conversations ({type(exc).__name__})"[:MAX_ERROR],
        }
