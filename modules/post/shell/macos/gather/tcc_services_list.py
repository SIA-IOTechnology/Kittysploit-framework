#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS TCC Services List",
        "description": "Run tccutil / sqlite hints for Transparency, Consent, and Control posture",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "tcc", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {"suggested_followups": ["post/shell/macos/gather/tcc_surfaces"]},
        },
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Not a Darwin session")
            return False
        print_info("=" * 80)
        print_status("TCC services")
        for cmd in (
            "tccutil list 2>/dev/null",
            "csrutil status 2>/dev/null",
            "sqlite3 --version 2>/dev/null",
        ):
            out = self.mac_execute(cmd)
            if out.strip():
                print_info(f"--- {cmd.split()[0]} ---\n{out.strip()[:2000]}")
        print_success("TCC services list complete")
        return True