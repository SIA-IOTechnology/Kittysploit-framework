#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Telegram session picker and per-session action menus."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

SESSIONS_PER_PAGE = 6

SHELL_PRESETS: Tuple[Tuple[str, str], ...] = (
    ("whoami", "whoami"),
    ("id", "id"),
    ("pwd", "pwd"),
    ("hostname", "hostname"),
)

BROWSER_PRESETS: Tuple[Tuple[str, str], ...] = (
    ("location.href", "location.href"),
    ("document.cookie", "document.cookie"),
    ("navigator.userAgent", "navigator.userAgent"),
)


def fetch_session_rows(framework) -> List[Dict[str, Any]]:
    from core.mission_board.session_bridge import list_sessions_payload

    payload = list_sessions_payload(framework)
    if not payload.get("ok"):
        return []
    return list(payload.get("sessions") or [])


def format_sessions_text(rows: List[Dict[str, Any]], *, page: int = 0) -> str:
    if not rows:
        return "No active sessions.\nStart a listener or browser_server, then refresh."
    start = page * SESSIONS_PER_PAGE
    chunk = rows[start : start + SESSIONS_PER_PAGE]
    lines = [f"Sessions (tap a button, page {page + 1}):"]
    for idx, row in enumerate(chunk, start=start):
        sid = str(row.get("id", ""))[:8]
        kind = row.get("kind", "?")
        host = row.get("host", "?")
        stype = row.get("status", "?")
        lines.append(f"  [{idx}] {sid}.. {kind} @ {host} ({stype})")
    if len(rows) > start + len(chunk):
        lines.append(f"  … {len(rows) - start - len(chunk)} more — use Next page")
    lines.append("\nOr: /session <full-uuid>")
    return "\n".join(lines)


def sessions_list_keyboard(
    rows: List[Dict[str, Any]],
    *,
    page: int = 0,
) -> Dict[str, Any]:
    start = page * SESSIONS_PER_PAGE
    chunk = rows[start : start + SESSIONS_PER_PAGE]
    buttons: List[List[Dict[str, str]]] = []
    row_btns: List[Dict[str, str]] = []
    for idx, sess in enumerate(chunk, start=start):
        sid = str(sess.get("id", ""))[:6]
        kind = str(sess.get("kind", "?"))[:1].upper()
        label = f"{idx}:{sid} {kind}"
        row_btns.append({"text": label, "callback_data": f"sl:{idx}"})
        if len(row_btns) == 2:
            buttons.append(row_btns)
            row_btns = []
    if row_btns:
        buttons.append(row_btns)

    nav: List[Dict[str, str]] = []
    if page > 0:
        nav.append({"text": "« Prev", "callback_data": f"sl:p:{page - 1}"})
    if start + len(chunk) < len(rows):
        nav.append({"text": "Next »", "callback_data": f"sl:p:{page + 1}"})
    if nav:
        buttons.append(nav)
    buttons.append(
        [
            {"text": "Refresh", "callback_data": "sl:rf"},
            {"text": "« Menu", "callback_data": "mn:me"},
        ]
    )
    return {"inline_keyboard": buttons}


def session_menu_keyboard(
    index: int,
    row: Dict[str, Any],
    *,
    operator: bool,
) -> Dict[str, Any]:
    kind = str(row.get("kind") or "standard")
    presets = BROWSER_PRESETS if kind == "browser" else SHELL_PRESETS
    buttons: List[List[Dict[str, str]]] = [
        [{"text": "Detail", "callback_data": f"sm:{index}:dt"}],
    ]
    if not operator:
        buttons.append(
            [
                {"text": "« Sessions", "callback_data": "sl:ls"},
                {"text": "« Menu", "callback_data": "mn:me"},
            ]
        )
        return {"inline_keyboard": buttons}

    buttons.insert(0, [{"text": "Open shell chat", "callback_data": f"sm:{index}:fc"}])
    preset_row: List[Dict[str, str]] = []
    for pidx, (label, _cmd) in enumerate(presets):
        short = label[:14]
        preset_row.append({"text": short, "callback_data": f"sm:{index}:pr:{pidx}"})
        if len(preset_row) == 2:
            buttons.append(preset_row)
            preset_row = []
    if preset_row:
        buttons.append(preset_row)

    if operator:
        buttons.append([{"text": "Kill session", "callback_data": f"sm:{index}:kl"}])
    buttons.append(
        [
            {"text": "« Sessions", "callback_data": "sl:ls"},
            {"text": "Refresh", "callback_data": f"sm:{index}:rf"},
        ]
    )
    return {"inline_keyboard": buttons}


def session_menu_title(row: Dict[str, Any]) -> str:
    sid = str(row.get("id", ""))[:8]
    kind = row.get("kind", "?")
    host = row.get("host", "?")
    stype = row.get("session_type", "")
    return f"Session menu\n{sid}.. [{kind}] {host} {stype}\nPick an action:"


def preset_command(row: Dict[str, Any], preset_index: int) -> Optional[str]:
    kind = str(row.get("kind") or "standard")
    presets = BROWSER_PRESETS if kind == "browser" else SHELL_PRESETS
    if preset_index < 0 or preset_index >= len(presets):
        return None
    return presets[preset_index][1]


def parse_session_callback(data: str) -> Optional[Tuple[str, Any]]:
    """
    Returns (kind, payload) for sl: / sm: callbacks.
    kinds: pick, page, list, menu_action
    """
    if not data.startswith(("sl:", "sm:")):
        return None

    if data.startswith("sl:"):
        rest = data[3:]
        if rest == "rf" or rest == "ls":
            return ("list", None)
        if rest.startswith("p:"):
            try:
                return ("page", int(rest.split(":", 1)[1]))
            except ValueError:
                return None
        try:
            return ("pick", int(rest))
        except ValueError:
            return None

    if data.startswith("sm:"):
        parts = data.split(":")
        if len(parts) < 3:
            return None
        try:
            index = int(parts[1])
        except ValueError:
            return None
        action = parts[2]
        extra = parts[3] if len(parts) > 3 else None
        if action == "pr" and extra is not None:
            try:
                return ("menu_action", (index, "preset", int(extra)))
            except ValueError:
                return None
        if action == "fc":
            return ("menu_action", (index, "focus", extra))
        return ("menu_action", (index, action, extra))
    return None