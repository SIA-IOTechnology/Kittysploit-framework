#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS Login Items",
        "description": "List login items via osascript (user-context)",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "persistence", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Not a Darwin session")
            return False
        script = (
            'osascript -e \'tell application "System Events" to get the name of every login item\' 2>/dev/null'
        )
        out = self.mac_execute(script)
        print_info("=" * 80)
        print_status("Login items")
        print_info(out.strip()[:2000] or "(none or automation denied)")
        print_success("Login items complete")
        return True