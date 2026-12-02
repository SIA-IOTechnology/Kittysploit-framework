#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Read-only Linux hardening audit (Lynis-style checklist categories).
"""

from __future__ import annotations

import json

from kittysploit import *
from lib.post.linux.hardening_audit import HardeningAuditRunner, LYNIS_STYLE_CHECKS
from lib.post.linux.session import LinuxSessionMixin
from lib.post.linux.system import System


class Module(Post, System, LinuxSessionMixin):
    __info__ = {
        "name": "Linux Hardening Audit (read-only)",
        "description": (
            "Lynis-inspired configuration review: SSH, auth, kernel sysctl, "
            "firewall/MAC, logging, containers — no modifications."
        ),
        "platform": Platform.LINUX,
        "author": "KittySploit Team",
        "session_type": [SessionType.SHELL, SessionType.METERPRETER, SessionType.SSH],
        "tags": ["linux", "hardening", "devsecops", "lynis", "config", "read-only"],
        "references": ["https://cisofy.com/lynis/"],
        "agent": {
            "risk": "passive",
            "effects": ["reconnaissance"],
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "consumes_capabilities": ["shell"],
                "suggested_followups": [
                    "post/shell/linux/gather/enum_protections",
                    "post/shell/linux/gather/sudo_policy_audit",
                    "post/shell/linux/gather/container_escape_check",
                ],
            },
        },
    }

    category_filter = OptString(
        "",
        "Comma-separated categories only (SSH, AUTH, KRNL, NET, FILE, LOGG, SECU, CONT)",
        False,
    )
    export_json = OptString("", "Optional loot JSON path", False)
    show_skipped = OptBool(False, "Print SKIPPED checks", False)

    def _execute(self, command: str) -> str:
        try:
            return (self.linux_execute(command) or "").strip()
        except Exception:
            return ""

    def run(self):
        if not self.linux_require_linux():
            return False

        print_info("=" * 80)
        print_status("Linux hardening audit (read-only)")

        checks = LYNIS_STYLE_CHECKS
        filt = {c.strip().upper() for c in str(self.category_filter or "").split(",") if c.strip()}
        if filt:
            checks = tuple(c for c in checks if c.category in filt)

        runner = HardeningAuditRunner(self._execute)
        results = runner.run_all(checks)

        counts = {"OK": 0, "WARN": 0, "FAIL": 0, "INFO": 0, "SKIPPED": 0}
        for row in results:
            status = row.get("status") or "INFO"
            counts[status] = counts.get(status, 0) + 1
            if status == "SKIPPED" and not self.show_skipped:
                continue
            prefix = {"OK": "OK", "WARN": "!!", "FAIL": "XX", "INFO": "--", "SKIPPED": ".."}.get(status, "?")
            print_info(f"  [{prefix}] {row.get('id')} {row.get('title')} ({status})")
            preview = (row.get("output_preview") or "").splitlines()
            for line in preview[:3]:
                if line.strip():
                    print_info(f"       {line[:120]}")

        print_info("-" * 80)
        print_success(
            f"Audit complete — FAIL={counts['FAIL']} WARN={counts['WARN']} "
            f"OK={counts['OK']} INFO={counts['INFO']}"
        )

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            payload = {"summary": counts, "checks": results}
            if self.write_out_dir(relpath, json.dumps(payload, indent=2), quiet=True):
                print_success(f"Exported to {self.output_dir_path(relpath)}")

        return True