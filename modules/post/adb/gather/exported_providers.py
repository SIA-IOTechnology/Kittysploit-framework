#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate exported ContentProviders per package."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Exported Content Providers",
        "description": "Parse dumpsys package for exported ContentProviders",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "content-provider", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": [
                    "post/adb/gather/exported_components",
                    "post/adb/manage/content_query",
                ],
            },
        },
    }

    third_party_only = OptBool(True, "Only third-party packages", False)
    package_filter = OptString("", "Limit to one package name", False)
    max_packages = OptInteger(20, "Max packages to inspect", False)

    def run(self):
        packages = self.adb_packages(
            third_party_only=bool(self.third_party_only),
            name_filter=str(self.package_filter or ""),
            limit=int(self.max_packages or 20),
        )
        print_info("=" * 80)
        print_status(f"Exported providers ({len(packages)} package(s))")
        total = 0
        for pkg in packages:
            dump = self.adb_run(f"dumpsys package {pkg}")
            providers = self.adb_chunk_exported(dump, "Provider")
            if not providers:
                continue
            print_info(f"\n  {pkg} ({len(providers)} exported provider(s))")
            for row in providers[:15]:
                print_info(f"    {row[:200]}")
            total += len(providers)

        print_success(f"Found {total} exported provider marker(s)")
        return True