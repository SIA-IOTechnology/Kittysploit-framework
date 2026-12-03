#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Highlight dangerous AppOps granted in allow mode."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


DANGEROUS_OPS = (
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "READ_CALL_LOG",
    "CAMERA",
    "RECORD_AUDIO",
    "COARSE_LOCATION",
    "FINE_LOCATION",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "RUN_IN_BACKGROUND",
    "MANAGE_EXTERNAL_STORAGE",
)


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB AppOps Survey",
        "description": "Scan dumpsys appops for sensitive ops in allow/foreground mode",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "appops", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {"suggested_followups": ["post/adb/permissions_audit"]},
        },
    }

    max_findings = OptInteger(40, "Max findings to print", False)

    def run(self):
        raw = self.adb_run("dumpsys appops")
        if not raw.strip():
            print_error("dumpsys appops returned no data")
            return False

        findings = []
        for op in DANGEROUS_OPS:
            for ln in raw.splitlines():
                low = ln.lower()
                if op.lower() in low and ("allow" in low or "foreground" in low):
                    findings.append(ln.strip())
                    break

        cap = max(5, int(self.max_findings or 40))
        findings = findings[:cap]

        print_info("=" * 80)
        print_status(f"AppOps survey ({len(findings)} sensitive hit(s))")
        for ln in findings:
            print_warning(f"  {ln[:220]}")

        if not findings:
            print_info("  (no obvious allow-mode hits in truncated scan)")

        print_success("AppOps survey complete")
        return True