#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""macOS shell session helpers."""

from __future__ import annotations


class MacosSessionMixin:
    def _mac_sid(self) -> str:
        return str(getattr(self, "session_id", "") or "").strip()

    def mac_execute(self, command: str) -> str:
        if not command:
            return ""
        if hasattr(self, "cmd_execute"):
            return str(self.cmd_execute(command) or "")
        return ""

    def mac_require_darwin(self) -> bool:
        out = self.mac_execute("uname -s 2>/dev/null")
        return "darwin" in out.lower()