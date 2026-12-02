#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Telegram reply keyboards (persistent bottom buttons)."""

from __future__ import annotations

from typing import Any, Dict, List

# Reply keyboard labels (must match TelegramBotService._handle_reply_label)
BTN_MENU = "Menu"
BTN_SESSIONS = "Sessions"
BTN_STATUS = "Status"
BTN_SERVICES = "Services"
BTN_UNFOCUS = "Unfocus"

SHELL_QUICK = ("whoami", "id", "pwd", "hostname", "ls")
BROWSER_QUICK = ("location.href", "document.cookie", "navigator.userAgent")


def main_reply_keyboard() -> Dict[str, Any]:
    return {
        "keyboard": [
            [BTN_MENU, BTN_SESSIONS, BTN_STATUS],
            [BTN_SERVICES],
        ],
        "resize_keyboard": True,
        "is_persistent": True,
    }


def focus_reply_keyboard(*, kind: str) -> Dict[str, Any]:
    quick = BROWSER_QUICK if kind == "browser" else SHELL_QUICK
    rows: List[List[Dict[str, str]]] = []
    row: List[Dict[str, str]] = []
    for label in quick:
        row.append({"text": label})
        if len(row) == 3:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([BTN_UNFOCUS, BTN_SESSIONS, BTN_MENU])
    return {
        "keyboard": rows,
        "resize_keyboard": True,
        "is_persistent": True,
        "input_field_placeholder": "Type a shell/JS command…",
    }


def remove_reply_keyboard() -> Dict[str, Any]:
    return {"remove_keyboard": True}