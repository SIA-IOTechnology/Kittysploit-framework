#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.macos.paths import TCC_DB_PATHS
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS TCC Surface Check",
        "description": "Check whether TCC databases are readable (privacy / consent posture)",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "tcc", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Session does not look like macOS (uname -s)")
            return False
        print_info("=" * 80)
        print_status("TCC database reachability")
        for path in TCC_DB_PATHS:
            cmd = f"test -r {path} && ls -la {path} || echo 'not readable'"
            out = self.mac_execute(cmd)
            print_info(f"  {path}")
            print_info(f"    {out.strip()[:500]}")
        print_success("TCC surface check complete")
        return True