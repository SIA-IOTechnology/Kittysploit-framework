#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Surface VIEW / BROWSABLE intent filters from installed packages."""

import re

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


VIEW_HINTS = (
    "android.intent.action.VIEW",
    "android.intent.category.BROWSABLE",
    "android.intent.category.DEFAULT",
)


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Deep Link Survey",
        "description": "List packages with VIEW/BROWSABLE intent filters (deeplink attack surface)",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "deeplink", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    third_party_only = OptBool(True, "Only third-party packages", False)
    max_packages = OptInteger(25, "Max packages to inspect", False)

    def run(self):
        packages = self.adb_packages(
            third_party_only=bool(self.third_party_only),
            limit=int(self.max_packages or 25),
        )
        print_info("=" * 80)
        print_status(f"Deep link survey ({len(packages)} package(s))")
        hits = 0
        scheme_re = re.compile(r"scheme=([^\s}]+)", re.IGNORECASE)

        for pkg in packages:
            dump = self.adb_run(f"dumpsys package {pkg}")
            if not any(h in dump for h in VIEW_HINTS[:2]):
                continue
            schemes = scheme_re.findall(dump)
            schemes = sorted(set(schemes))[:12]
            print_info(f"  {pkg}: schemes={schemes or ['(unspecified)']}")
            hits += 1

        print_success(f"Packages with VIEW/BROWSABLE surface: {hits}")
        return True