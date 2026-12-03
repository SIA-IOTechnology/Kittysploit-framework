#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Start an explicit activity component via `am start`."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Start Activity",
        "description": "Launch an explicit activity with `am start -n package/activity`",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "manage", "post"],
        "agent": {"risk": "active", "approval_required": True, "effects": ["ui_action"]},
    }

    component = OptString("", "Activity component package/.ActivityName", True)
    extra_flags = OptString("", "Extra am start flags (e.g. -W -S)", False)
    dry_run = OptBool(True, "Only print command", False)

    def run(self):
        comp = str(self.component or "").strip()
        if not comp or "/" not in comp:
            print_error("component must look like com.app/.MainActivity")
            return False
        flags = str(self.extra_flags or "").strip()
        cmd = f"am start {flags} -n {comp}".strip()
        print_status(f"Command: {cmd}")
        if self.dry_run:
            print_warning("dry_run — not starting activity")
            return True
        out = self.adb_run(cmd)
        print_info(out.strip()[:2000] or "(no output)")
        print_success("am start invoked")
        return True