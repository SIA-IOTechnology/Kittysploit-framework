#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Structured scanner progress events for KittyCosmic (Socket.IO)."""

from __future__ import annotations

import threading
from contextvars import ContextVar, Token
from typing import Any, Callable, Dict, List, Optional

SCHEMA = "kittysploit-scanner-progress/1"
FINDING_SCHEMA = "kittysploit-scanner-finding/1"

_TERMINAL_SESSION: ContextVar[Optional[str]] = ContextVar("scanner_terminal_session", default=None)
_DISPATCH_SESSION: ContextVar[Optional[str]] = ContextVar("scanner_dispatch_session", default=None)

_LOCK = threading.Lock()
_EMITTERS: List[Callable[[Dict[str, Any]], None]] = []


def bind_scanner_terminal_session(session_id: Optional[str]) -> Token:
    """Bind KittyCosmic terminal session for the current worker thread (scanner UI)."""
    return _TERMINAL_SESSION.set(str(session_id).strip() if session_id else None)


def clear_scanner_terminal_session(token: Optional[Token] = None) -> None:
    if token is not None:
        try:
            _TERMINAL_SESSION.reset(token)
            return
        except LookupError:
            pass
    _TERMINAL_SESSION.set(None)


def bind_scanner_dispatch_session(session_id: Optional[str]) -> Token:
    """Bind scanner UI Socket.IO room for dispatch jobs (no output-handler thread)."""
    return _DISPATCH_SESSION.set(str(session_id).strip() if session_id else None)


def clear_scanner_dispatch_session(token: Optional[Token] = None) -> None:
    if token is not None:
        try:
            _DISPATCH_SESSION.reset(token)
            return
        except LookupError:
            pass
    _DISPATCH_SESSION.set(None)


def _active_output_handler():
    """Best-effort resolve the live OutputHandler (framework or KittyCosmic global)."""
    try:
        import kittycosmic as kc  # type: ignore

        fw = getattr(kc, "framework", None)
        oh = getattr(fw, "output_handler", None) if fw else None
        if oh is not None:
            return oh
        return getattr(kc, "output_handler", None)
    except Exception:
        return None


def resolve_scanner_terminal_session() -> Optional[str]:
    bound = (_TERMINAL_SESSION.get() or "").strip()
    if bound:
        return bound
    dispatch = (_DISPATCH_SESSION.get() or "").strip()
    if dispatch:
        return dispatch
    handler = _active_output_handler()
    if handler and hasattr(handler, "get_current_session_id"):
        sid = handler.get_current_session_id()
        return str(sid).strip() if sid else None
    return None


def register_scanner_progress_emitter(fn: Callable[[Dict[str, Any]], None]) -> None:
    with _LOCK:
        if fn not in _EMITTERS:
            _EMITTERS.append(fn)


def unregister_scanner_progress_emitter(fn: Callable[[Dict[str, Any]], None]) -> None:
    with _LOCK:
        if fn in _EMITTERS:
            _EMITTERS.remove(fn)


def publish_scanner_progress(
    *,
    session_id: Optional[str],
    label: str,
    current: int,
    total: int,
    extra: str = "",
    phase: str = "running",
) -> None:
    """
    Emit a structured progress event when the active terminal session is a
    KittyCosmic scanner UI session (session_id prefix ``scanner_``).
    """
    sid = str(session_id or resolve_scanner_terminal_session() or "").strip()
    if not sid or not sid.startswith("scanner_"):
        return
    total_n = max(int(total), 1)
    current_n = max(0, min(int(current), total_n))
    pct = round(100.0 * current_n / total_n, 2)
    payload: Dict[str, Any] = {
        "schema": SCHEMA,
        "session_id": sid,
        "label": str(label or "Scanning"),
        "current": current_n,
        "total": total_n,
        "percent": pct,
        "extra": str(extra or "").strip(),
        "phase": str(phase or "running"),
    }
    with _LOCK:
        emitters = list(_EMITTERS)
    for emit in emitters:
        try:
            emit(payload)
        except Exception:
            pass


def publish_scanner_finding(
    *,
    session_id: Optional[str],
    finding: Dict[str, Any],
    total: int,
) -> None:
    """Emit one structured finding row for the KittyCosmic scanner dashboard."""
    sid = str(session_id or resolve_scanner_terminal_session() or "").strip()
    if not sid or not sid.startswith("scanner_"):
        return
    if not isinstance(finding, dict):
        return
    payload: Dict[str, Any] = {
        "schema": FINDING_SCHEMA,
        "session_id": sid,
        "finding": finding,
        "total": max(int(total), 0),
    }
    with _LOCK:
        emitters = list(_EMITTERS)
    for emit in emitters:
        try:
            emit(payload)
        except Exception:
            pass


__all__ = [
    "SCHEMA",
    "FINDING_SCHEMA",
    "bind_scanner_dispatch_session",
    "bind_scanner_terminal_session",
    "clear_scanner_dispatch_session",
    "clear_scanner_terminal_session",
    "publish_scanner_finding",
    "publish_scanner_progress",
    "register_scanner_progress_emitter",
    "resolve_scanner_terminal_session",
    "unregister_scanner_progress_emitter",
]