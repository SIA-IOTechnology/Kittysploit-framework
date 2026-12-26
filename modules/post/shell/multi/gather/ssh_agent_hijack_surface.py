#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Check SSH_AUTH_SOCK, agent forwarding environment, and loaded key hints."""

from __future__ import annotations

import json
from typing import Any, Dict

from kittysploit import *
from lib.post.shell.platform_detect import detect_shell_platform


class Module(Post):
    __info__ = {
        "name": "SSH Agent Hijack Surface",
        "description": (
            "Report SSH agent socket paths, forwarding-related environment variables, "
            "and ssh-add -l output when an agent is reachable."
        ),
        "author": "KittySploit Team",
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["ssh", "agent", "credentials", "gather", "multi"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "post/shell/multi/gather/credential_exposure_check",
                    "post/shell/linux/gather/gather_credentials",
                ],
            },
        },
    }

    def run(self):
        platform = detect_shell_platform(self.cmd_execute)
        print_info("=" * 80)
        print_status(f"SSH agent surface ({platform})")

        if "win" in platform:
            print_info("SSH agent audit targets Unix-like shells; limited signal on pure Windows")
            return self.module_result(success=True, data={"skipped": "windows"})

        cmd = (
            "printf 'SSH_AUTH_SOCK=%s\\n' \"${SSH_AUTH_SOCK:-}\"; "
            "printf 'SSH_AGENT_PID=%s\\n' \"${SSH_AGENT_PID:-}\"; "
            "env | grep -iE '^(SSH_|GPG_AGENT)' 2>/dev/null | head -n 15; "
            "command -v ssh-add >/dev/null && ssh-add -l 2>&1 | head -n 10"
        )
        out = self.cmd_execute(cmd) or ""
        print_info(out[:2500] or "(no agent hints)")

        hijackable = "SSH_AUTH_SOCK=" in out and "SSH_AUTH_SOCK=\n" not in out
        if hijackable:
            print_warning("SSH agent socket present — review forwarding and user key exposure")

        return self.module_result(success=True, data={"output": out, "agent_present": hijackable})