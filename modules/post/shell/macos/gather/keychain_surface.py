#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.macos.paths import KEYCHAIN_HINT_PATHS
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS Keychain Surface",
        "description": "List keychain directories and login keychain metadata (no bulk dump)",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "keychain", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Not a Darwin session")
            return False
        print_info("=" * 80)
        print_status("Keychain surface")
        for path in KEYCHAIN_HINT_PATHS:
            out = self.mac_execute(f"ls -la {path} 2>/dev/null | head -n 25")
            print_info(f"--- {path} ---\n{out.strip()[:1500] or '(unreadable)'}")
        meta = self.mac_execute("security list-keychains 2>/dev/null")
        if meta.strip():
            print_info(f"list-keychains:\n{meta.strip()[:1200]}")
        dump_hint = self.mac_execute("security dump-keychain -h 2>&1 | head -n 5")
        if dump_hint:
            print_info(f"dump-keychain help: {dump_hint.strip()[:400]}")
        print_success("Keychain surface complete")
        return True