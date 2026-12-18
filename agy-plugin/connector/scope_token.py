"""Local credentials management and single-use HMAC scope tokens for agy PreToolUse -> MCP."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
from typing import Optional

CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,120}$")
MAX_TOKEN_AGE_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 30
MAX_CONSUMED_NONCES = 4096


def connector_root(root: Optional[str | Path] = None) -> Path:
    """Return the local state directory for Agy Connector (~/.gemini/agy-connector)."""
    raw = root or os.environ.get("AGY_CONNECTOR_HOME")
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".gemini" / "agy-connector").resolve()


def credentials_path(root: Optional[str | Path] = None) -> Path:
    return connector_root(root) / "credentials.json"


def _restrict_dir(path: Path) -> None:
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _restrict_file(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def atomic_write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _restrict_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        _restrict_file(path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def is_weak_secret(code: str) -> bool:
    if not isinstance(code, str) or len(code) < 16:
        return True
    return len(set(code)) < 8


def load_secret(root: Optional[str | Path] = None) -> Optional[str]:
    path = credentials_path(root)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    code = payload.get("pairingCode") if isinstance(payload, dict) else None
    if isinstance(code, str) and not is_weak_secret(code):
        return code
    return None


def load_or_create_secret(root: Optional[str | Path] = None) -> str:
    existing = load_secret(root)
    if existing:
        return existing
    return rotate_secret(root)


def rotate_secret(root: Optional[str | Path] = None) -> str:
    code = secrets.token_urlsafe(32)
    path = credentials_path(root)
    atomic_write_json(
        path,
        {
            "pairingCode": code,
            "createdAt": int(time.time()),
        },
        mode=0o600,
    )
    return code


def hmac_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def mint_scope_token(
    secret: str,
    conversation_id: str,
    tool_name: str,
    *,
    now: Optional[int] = None,
) -> str:
    """Create a short-lived, single-use HMAC scope token binding a tool call to *conversation_id*."""
    conv = str(conversation_id or "").strip()
    tool = str(tool_name or "").strip()
    if not CLIENT_ID_RE.fullmatch(conv):
        raise ValueError("invalid conversationId")
    if not TOOL_NAME_RE.fullmatch(tool):
        raise ValueError("invalid tool_name")
    ts = int(time.time() if now is None else now)
    nonce = secrets.token_hex(12)
    sig = hmac_hex(secret, f"scope:{conv}:{tool}:{ts}:{nonce}")
    return f"{conv}.{ts}.{nonce}.{sig}"


def verify_scope_token(
    secret: str,
    token: str,
    tool_name: str,
    *,
    consumed_nonces: Optional[dict[str, float]] = None,
    now: Optional[float] = None,
    max_age: int = MAX_TOKEN_AGE_SECONDS,
) -> str:
    """Verify *token* for *tool_name* and return the authenticated conversationId.

    Raises ValueError on any format, signature, expiry, tool-mismatch, or replay failure.
    """
    if not isinstance(token, str) or not token:
        raise ValueError("missing scope token")
    parts = token.split(".")
    if len(parts) != 4:
        raise ValueError("malformed scope token")
    conv, ts_str, nonce, sig = parts
    if not CLIENT_ID_RE.fullmatch(conv):
        raise ValueError("invalid conversationId in scope token")
    tool = str(tool_name or "").strip()
    if not TOOL_NAME_RE.fullmatch(tool):
        raise ValueError("invalid tool name")
    if not re.fullmatch(r"[0-9a-f]{16,64}", nonce):
        raise ValueError("invalid nonce in scope token")
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        raise ValueError("invalid signature format in scope token")
    try:
        ts = int(ts_str)
    except ValueError as exc:
        raise ValueError("invalid timestamp in scope token") from exc

    current = time.time() if now is None else float(now)
    age = current - ts
    if age < -MAX_CLOCK_SKEW_SECONDS or age > max_age:
        raise ValueError("scope token expired")

    expected = hmac_hex(secret, f"scope:{conv}:{tool}:{ts}:{nonce}")
    if not hmac.compare_digest(sig, expected):
        raise ValueError("invalid scope token signature")

    if consumed_nonces is not None:
        cutoff = current - max_age - MAX_CLOCK_SKEW_SECONDS
        if len(consumed_nonces) >= MAX_CONSUMED_NONCES:
            for old_nonce in [k for k, seen_at in consumed_nonces.items() if seen_at < cutoff]:
                consumed_nonces.pop(old_nonce, None)
            while len(consumed_nonces) >= MAX_CONSUMED_NONCES:
                consumed_nonces.pop(next(iter(consumed_nonces)), None)
        if nonce in consumed_nonces:
            raise ValueError("scope token replay detected")
        consumed_nonces[nonce] = current

    return conv
