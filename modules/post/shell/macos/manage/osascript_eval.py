#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS Osascript Eval",
        "description": "Run a bounded osascript -e snippet (lab automation / authorized)",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "osascript", "manage", "post"],
        "agent": {"risk": "active", "approval_required": True, "effects": ["ui_action"]},
    }

    script = OptString('return "kittysploit"', "AppleScript/expression passed to osascript -e", True)
    dry_run = OptBool(True, "Print command only", False)

    def run(self):
        if not self.mac_require_darwin():
            print_error("Not a Darwin session")
            return False
        body = str(self.script or "").replace("'", "'\\''")
        cmd = f"osascript -e '{body}'"
        print_status(f"Command: {cmd}")
        if self.dry_run:
            print_warning("dry_run — not executing")
            return True
        out = self.mac_execute(cmd)
        print_info(out.strip()[:4000] or "(no output)")
        print_success("osascript complete")
        return True