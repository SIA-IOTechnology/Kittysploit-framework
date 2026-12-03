#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Browser module tree health check."""

import os

from kittysploit import *

THEMES = ("gather", "manage", "recon", "persistence", "phishing", "csrf", "check", "exploit")


class Module(Post):
    __info__ = {
        "name": "Browser Placement Status",
        "description": "Verify post/browser layout (auxiliary/ removed)",
        "session_type": SessionType.BROWSER,
        "tags": ["browser", "meta", "post"],
    }

    def check(self):
        return True

    def run(self):
        base = os.path.join("modules", "post", "browser")
        print_info("=" * 80)
        print_status("post/browser layout")
        total = 0
        for theme in THEMES:
            path = os.path.join(base, theme)
            if not os.path.isdir(path):
                print_warning(f"  missing directory: {theme}/")
                continue
            count = sum(
                1 for r, _, fs in os.walk(path) for f in fs if f.endswith(".py") and not f.startswith("__")
            )
            total += count
            print_info(f"  {theme}/: {count}")
        aux = os.path.join(base, "auxiliary")
        if os.path.exists(aux):
            print_error("  auxiliary/ still present — should be removed")
            return False
        print_info(f"  total modules: {total}")
        print_success("Browser tree is clean")
        return True