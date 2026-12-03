#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Show resumed / top activities from dumpsys activity."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Foreground Stack",
        "description": "Highlight top/resumed activities and task stack from dumpsys activity",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints"]},
    }

    def run(self):
        raw = self.adb_run("dumpsys activity activities")
        keys = (
            "topResumedActivity",
            "mResumedActivity",
            "ResumedActivity",
            "mFocusedActivity",
        )
        lines = [ln.strip() for ln in raw.splitlines() if any(k in ln for k in keys)]

        print_info("=" * 80)
        print_status("Foreground / resumed activities")
        if not lines:
            top = self.adb_run("dumpsys activity top")
            print_info(top.strip()[:4000] or "(no activity dump available)")
        else:
            for ln in lines[:25]:
                print_info(f"  {ln[:240]}")

        print_success("Foreground stack snapshot complete")
        return True