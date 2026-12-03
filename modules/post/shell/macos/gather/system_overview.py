#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS System Overview",
        "description": "Gather sw_vers, uname, and current user context on a Darwin shell",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints"]},
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Session does not look like macOS (uname -s)")
            return False
        cmds = (
            "sw_vers 2>/dev/null",
            "uname -a",
            "id",
            "csrutil status 2>/dev/null || echo 'csrutil: unavailable'",
        )
        print_info("=" * 80)
        print_status("macOS system overview")
        for cmd in cmds:
            out = self.mac_execute(cmd)
            if out.strip():
                print_info(f"--- {cmd} ---\n{out.strip()[:2000]}")
        print_success("macOS overview complete")
        return True