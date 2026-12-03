#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List exported Android activities/services/receivers (attack surface)."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Exported Components",
        "description": (
            "Parse `dumpsys package` for exported activities, services, "
            "and receivers on an Android session."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": [
                    "post/adb/gather/exported_providers",
                    "post/adb/gather/deep_link_survey",
                ],
            },
        },
    }

    package_filter = OptString("", "Limit to one package name", False)
    max_packages = OptInteger(15, "Max packages to inspect", False)

    def run(self):
        filt = str(self.package_filter or "").strip()
        packages = self.adb_packages(
            name_filter=filt,
            limit=max(1, int(self.max_packages or 15)),
        )

        print_info("=" * 80)
        print_status(f"Exported components ({len(packages)} package(s))")
        total = 0
        for pkg in packages:
            dump = self.adb_run(f"dumpsys package {pkg}")
            if not dump:
                continue
            exported_lines = [
                ln.strip()
                for ln in dump.splitlines()
                if "exported=true" in ln.lower() or "android:exported" in ln.lower()
            ]
            if not exported_lines:
                continue
            print_info(f"\n  {pkg} ({len(exported_lines)} exported line(s))")
            for ln in exported_lines[:12]:
                print_info(f"    {ln[:160]}")
            total += len(exported_lines)

        print_success(f"Scanned {len(packages)} package(s), {total} exported marker(s)")
        return True