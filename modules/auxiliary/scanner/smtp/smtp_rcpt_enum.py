#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP RCPT TO mailbox existence hints (VRFY alternative)."""

from __future__ import annotations

import json
import os
from typing import List

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.smtp.client import SmtpScanner, SmtpScannerMixin

DEFAULT_LOCALPARTS = [
    "admin",
    "postmaster",
    "info",
    "support",
    "sales",
    "contact",
    "webmaster",
    "hostmaster",
    "abuse",
    "mail",
    "test",
    "root",
]


class Module(Auxiliary, Tcp_scanner_client, SmtpScannerMixin):
    __info__ = {
        "name": "SMTP RCPT TO User Enumeration",
        "description": (
            "Uses MAIL FROM/RCPT TO responses to guess valid local mailboxes when "
            "VRFY is disabled. Results vary by MTA; treat as hints only."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "smtp", "enum", "rcpt"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 15,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "consumes_capabilities": ["service_identified"],
            },
        },
    }

    port = OptPort(25, "SMTP port", True)
    domain = OptString("", "Recipient domain (defaults to target hostname)", False)
    usernames_file = OptFile("", "Local parts to test (one per line)", False)
    use_starttls = OptBool(False, "Use STARTTLS when offered", False)
    mail_from = OptString("probe@example.com", "MAIL FROM address", False)
    output_file = OptString("", "Optional JSON output", False)

    def _localparts(self) -> List[str]:
        path = str(self.usernames_file or "").strip()
        if path and os.path.isfile(path):
            values: List[str] = []
            with open(path, "r", encoding="utf-8", errors="ignore") as fp:
                for raw in fp:
                    line = raw.strip()
                    if line and not line.startswith("#"):
                        values.append(line.split("@", 1)[0])
            return values or list(DEFAULT_LOCALPARTS)
        return list(DEFAULT_LOCALPARTS)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 25)
        if not self.is_tcp_open(host=host, port=port):
            return {"error": "port_closed"}

        smtp = self.smtp_scanner(host=host, port=port)
        caps = smtp.probe_capabilities()
        banner = str(caps.get("banner") or "")
        domain = str(self.domain or "").strip() or SmtpScanner.guess_mail_domain(host, banner)
        print_info(f"RCPT TO enumeration on {host}:{port} domain={domain}")

        likely: List[str] = []
        greylisted: List[str] = []
        for local in self._localparts():
            info = smtp.probe_rcpt_user(
                local,
                domain,
                use_starttls=bool(self.use_starttls),
                mail_from=str(self.mail_from or "probe@example.com"),
            )
            addr = str(info.get("address") or "")
            if info.get("likely_valid"):
                print_success(f"RCPT accepted (likely valid): {addr}")
                likely.append(addr)
            elif info.get("greylisted"):
                print_info(f"RCPT temporary/greylist: {addr} ({info.get('code')})")
                greylisted.append(addr)
            elif info.get("error"):
                print_error(str(info["error"]))
                break

        data = {
            "target": host,
            "port": port,
            "domain": domain,
            "likely_valid": likely,
            "greylisted": greylisted,
        }
        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data