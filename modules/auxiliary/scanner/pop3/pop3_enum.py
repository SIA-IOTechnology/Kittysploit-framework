#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POP3 banner, CAPA, and auth surface enumeration."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.pop3.client import Pop3ScannerMixin


class Module(Auxiliary, Tcp_scanner_client, Pop3ScannerMixin):
    __info__ = {
        "name": "POP3 Service Enumeration",
        "description": (
            "Connects to POP3, reads the greeting, issues CAPA, and reports "
            "STLS and supported authentication mechanisms."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "pop3", "mail", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "pop3"},
                    {"capability": "mail_auth_surface", "from_detail": "auth_methods"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/pop3/pop3_stls_audit",
                    "scanner/tcp/pop3_detect",
                ],
            },
        },
    }

    port = OptPort(110, "POP3 port (110 or 995 for implicit TLS audit)", True)
    output_file = OptString("", "Optional JSON output file", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 110)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} is closed")
            return {"error": "port_closed"}

        pop3 = self.pop3_scanner(host=host, port=port)
        caps = pop3.probe_capabilities()
        data = dict(caps)
        data["target"] = host
        data["port"] = port

        if not caps.get("detected"):
            print_error(caps.get("error") or "POP3 probe failed")
            return data

        print_success(f"POP3 on {host}:{port}")
        if caps.get("banner"):
            print_info(f"Banner: {str(caps['banner'])[:120]}")
        features = caps.get("capabilities") or []
        if features:
            print_info(f"CAPA: {', '.join(features[:20])}")
        auth_methods = caps.get("auth_methods") or []
        if auth_methods:
            print_info(f"Auth hints: {', '.join(auth_methods)}")
        if caps.get("stls_offered"):
            print_info("STLS offered")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data