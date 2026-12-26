#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""JSONL transport log for listeners/web/websocket (close codes, recv/send milestones)."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

_LOCK = threading.Lock()
_CONSOLE_EMITTED: set[str] = set()


def _log_path() -> Path:
    root = Path.home() / ".kittysploit" / "logs"
    root.mkdir(parents=True, exist_ok=True)
    return root / "websocket_transport.jsonl"


def websocket_transport_log_path() -> Path:
    """Operator-side JSONL log for WebSocket transport events."""
    return _log_path()


def tail_websocket_transport_log(
    session_id: str = "",
    *,
    limit: int = 30,
) -> list[Dict[str, Any]]:
    """Return up to ``limit`` most recent log rows, optionally filtered by session_id."""
    path = _log_path()
    if not path.is_file():
        return []
    limit = max(1, int(limit or 30))
    sid = str(session_id or "").strip()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rows: list[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if sid and str(row.get("session_id") or "") != sid:
            continue
        rows.append(row)
    return rows[-limit:]


def describe_websocket_close(
    exc: Optional[BaseException] = None,
    ws: Any = None,
) -> Dict[str, Any]:
    """Normalize close code/reason (RFC 6455 / library-specific)."""
    code: Optional[int] = None
    reason: str = ""
    exc_name = ""
    if exc is not None:
        exc_name = type(exc).__name__
        code = getattr(exc, "code", None)
        reason = str(getattr(exc, "reason", "") or "")
        args = getattr(exc, "args", None)
        if code is None and args:
            first = args[0]
            if isinstance(first, int):
                code = first
            elif isinstance(first, tuple) and first:
                if isinstance(first[0], int):
                    code = first[0]
                if len(first) > 1 and not reason:
                    reason = str(first[1] or "")

    if ws is not None:
        for attr in ("close_code", "rcvd_close_code"):
            val = getattr(ws, attr, None)
            if isinstance(val, int) and code is None:
                code = val
        for attr in ("close_reason", "rcvd_close_reason"):
            val = getattr(ws, attr, None)
            if val and not reason:
                reason = str(val)

    if code is None and exc is not None:
        # Abnormal shutdown without close frame (typical library mapping).
        if "ConnectionClosedError" in exc_name or "ConnectionClosedOK" in exc_name:
            code = getattr(exc, "code", 1006)

    now = time.time()
    iso = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return {
        "ts": now,
        "iso": iso,
        "code": code,
        "reason": reason,
        "exc": exc_name,
    }


def log_websocket_event(
    event: str,
    *,
    session_id: str = "",
    peer: str = "",
    exc: Optional[BaseException] = None,
    ws: Any = None,
    detail: str = "",
    console_key: str = "",
    emit_console: bool = False,
) -> Dict[str, Any]:
    """Append one JSON line; optionally print the first close line per ``console_key``."""
    row = describe_websocket_close(exc, ws)
    row.update(
        {
            "event": event,
            "session_id": session_id or "",
            "peer": peer or "",
        }
    )
    if detail:
        row["detail"] = detail

    line = json.dumps(row, ensure_ascii=False)
    with _LOCK:
        try:
            with open(_log_path(), "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    show = emit_console
    key = console_key or f"{session_id}:{peer}:{event}"
    if emit_console and key:
        with _LOCK:
            if key in _CONSOLE_EMITTED:
                show = False
            else:
                _CONSOLE_EMITTED.add(key)

    if show:
        try:
            from core.output_handler import print_warning

            code = row.get("code")
            reason = row.get("reason") or ""
            exc_bit = f" ({row['exc']})" if row.get("exc") else ""
            detail_bit = f" — {detail}" if detail else ""
            print_warning(
                f"[WebSocket] {row['iso']} event={event} code={code} "
                f"reason={reason!r}{exc_bit}{detail_bit} peer={peer or '?'}"
            )
        except Exception:
            pass

    if os.environ.get("KITTY_WS_TRACE") == "1" and event.startswith(("send", "recv")):
        try:
            from core.output_handler import print_info

            print_info(f"[WebSocket trace] {line}")
        except Exception:
            pass

    return row