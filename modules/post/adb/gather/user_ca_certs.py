#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""User-installed CAs and proxy knobs (MITM / trust posture)."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB User CA & Proxy Posture",
        "description": "List user CA install dir, HTTP proxy, and ADB-over-TCP hints",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "certs", "proxy", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def run(self):
        checks = (
            ("user_cacerts", "ls -la /data/misc/user/0/cacerts-added 2>/dev/null"),
            ("user_cacerts_legacy", "ls -la /data/misc/keychain/cacerts-added 2>/dev/null"),
            ("http_proxy", "settings get global http_proxy"),
            ("global_proxy", "settings get global global_http_proxy_host"),
            ("adb_tcp_port", "getprop service.adb.tcp.port"),
            ("adb_wifi", "settings get global adb_wifi_enabled 2>/dev/null"),
            ("verifier", "settings get global package_verifier_enable"),
        )

        print_info("=" * 80)
        print_status("User CA / network trust posture")
        for label, cmd in checks:
            out = self.adb_run(cmd).strip()
            if out and "No such file" not in out:
                print_info(f"  {label}: {out[:500]}")
            elif label.startswith("user_cacerts"):
                print_info(f"  {label}: (unavailable or empty — may need higher privileges)")

        print_success("CA/proxy posture check complete")
        return True