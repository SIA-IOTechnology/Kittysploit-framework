#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Fire a VIEW intent (deeplink) for authorized deeplink testing."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Send VIEW Intent",
        "description": "Run `am start -a android.intent.action.VIEW -d <uri>` on device",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "deeplink", "manage", "post"],
        "agent": {"risk": "active", "approval_required": True, "effects": ["ui_action"]},
    }

    uri = OptString("https://example.com/", "Intent data URI", True)
    package = OptString("", "Optional target package (-p)", False)
    dry_run = OptBool(True, "Only print command", False)

    def run(self):
        uri = str(self.uri or "").strip()
        if not uri:
            print_error("uri is required")
            return False
        pkg = str(self.package or "").strip()
        parts = ["am", "start", "-a", "android.intent.action.VIEW", "-d", _shlex(uri)]
        if pkg:
            parts.extend(["-p", _shlex(pkg)])
        cmd = " ".join(parts)
        print_status(f"Command: {cmd}")
        if self.dry_run:
            print_warning("dry_run — not sending intent")
            return True
        out = self.adb_run(cmd)
        print_info(out.strip()[:2000] or "(no output)")
        print_success("VIEW intent sent")
        return True


def _shlex(value: str) -> str:
    if not value:
        return "''"
    if " " in value or "'" in value:
        return "'" + value.replace("'", "'\\''") + "'"
    return value