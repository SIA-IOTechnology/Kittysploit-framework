#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IMAP banner, CAPABILITY, and auth surface enumeration."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.imap.client import ImapScannerMixin


class Module(Auxiliary, Tcp_scanner_client, ImapScannerMixin):
    __info__ = {
        "name": "IMAP Service Enumeration",
        "description": (
            "Connects to IMAP, reads the greeting, issues CAPABILITY, and reports "
            "STARTTLS, LOGINDISABLED, and advertised AUTH mechanisms."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "imap", "mail", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "imap"},
                    {"capability": "mail_auth_surface", "from_detail": "auth_methods"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/imap/imap_tls_audit",
                    "scanner/tcp/imap_detect",
                ],
            },
        },
    }

    port = OptPort(143, "IMAP port (143 or 993 for implicit TLS audit module)", True)
    output_file = OptString("", "Optional JSON output file", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 143)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} is closed")
            return {"error": "port_closed"}

        imap = self.imap_scanner(host=host, port=port)
        caps = imap.probe_capabilities()
        data = dict(caps)
        data["target"] = host
        data["port"] = port

        if not caps.get("detected"):
            print_error(caps.get("error") or "IMAP probe failed")
            return data

        print_success(f"IMAP on {host}:{port}")
        if caps.get("banner"):
            print_info(f"Banner: {str(caps['banner'])[:120]}")
        auth_methods = caps.get("auth_methods") or []
        if auth_methods:
            print_info(f"AUTH mechanisms: {', '.join(auth_methods)}")
        else:
            print_info("No AUTH mechanisms advertised")
        if caps.get("starttls_offered"):
            print_info("STARTTLS offered")
        if caps.get("login_disabled"):
            print_warning("LOGINDISABLED — plaintext LOGIN may be blocked")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data