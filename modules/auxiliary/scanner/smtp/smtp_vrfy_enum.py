#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP VRFY username enumeration."""

from __future__ import annotations

import json
import os
from typing import List

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.smtp.client import SmtpScannerMixin

DEFAULT_VRFY_USERS = [
    "admin",
    "postmaster",
    "root",
    "info",
    "webmaster",
    "hostmaster",
    "abuse",
    "mail",
    "test",
    "support",
]


class Module(Auxiliary, Tcp_scanner_client, SmtpScannerMixin):
    __info__ = {
        "name": "SMTP VRFY User Enumeration",
        "description": "Tests SMTP VRFY for a list of usernames when the server advertises VRFY.",
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "smtp", "enum", "vrfy"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 12,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
        },
    }

    port = OptPort(25, "SMTP port", True)
    usernames_file = OptFile("", "Usernames to test (one per line)", False)
    use_starttls = OptBool(False, "Use STARTTLS when offered", False)
    output_file = OptString("", "Optional JSON output file", False)

    def _users(self) -> List[str]:
        path = str(self.usernames_file or "").strip()
        if path and os.path.isfile(path):
            users: List[str] = []
            with open(path, "r", encoding="utf-8", errors="ignore") as fp:
                for raw in fp:
                    line = raw.strip()
                    if line and not line.startswith("#"):
                        users.append(line)
            return users or list(DEFAULT_VRFY_USERS)
        return list(DEFAULT_VRFY_USERS)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 25)
        valid: List[str] = []
        for user in self._users():
            info = self.smtp_scanner(host=host, port=port).probe_vrfy(
                user,
                use_starttls=bool(self.use_starttls),
            )
            if info.get("error") == "vrfy_not_advertised":
                print_warning("Server does not advertise VRFY — aborting")
                return {"error": "vrfy_not_advertised"}
            if info.get("exists"):
                print_success(f"VRFY suggests valid user: {user}")
                valid.append(user)
            elif info.get("detected"):
                print_info(f"VRFY {user}: {str(info.get('response', ''))[:80]}")

        data = {"target": host, "port": port, "valid_users": valid}
        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data