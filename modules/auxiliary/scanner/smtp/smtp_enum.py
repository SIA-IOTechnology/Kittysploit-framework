#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP banner, EHLO capabilities, and misconfiguration hints."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.smtp.client import SmtpScannerMixin


class Module(Auxiliary, Tcp_scanner_client, SmtpScannerMixin):
    __info__ = {
        "name": "SMTP Service Enumeration",
        "description": (
            "Connects to SMTP, collects EHLO capabilities (AUTH, STARTTLS, VRFY), "
            "and optionally tests third-party open relay."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "smtp", "mail", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "smtp"},
                    {"capability": "smtp_auth_surface", "from_detail": "auth_methods"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/smtp/smtp_auth_login",
                    "auxiliary/scanner/smtp/smtp_vrfy_enum",
                    "auxiliary/scanner/smtp/smtp_rcpt_enum",
                    "auxiliary/scanner/smtp/smtp_tls_audit",
                    "scanner/tcp/smtp_open_relay",
                ],
            },
        },
    }

    port = OptPort(25, "SMTP port (25, 465, 587)", True)
    use_starttls = OptBool(False, "Negotiate STARTTLS before EHLO capability read", False)
    check_open_relay = OptBool(False, "Run a safe third-party RCPT TO open-relay probe", False)
    output_file = OptString("", "Optional JSON output file", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 25)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} is closed")
            return {"error": "port_closed"}

        auto_tls = bool(self.use_starttls) or port in (587, 465)
        smtp = self.smtp_scanner(host=host, port=port)
        caps = smtp.probe_capabilities(use_starttls=auto_tls)
        data = dict(caps)
        data["target"] = host
        data["port"] = port

        if not caps.get("detected"):
            print_error(caps.get("error") or "SMTP probe failed")
            return data

        print_success(f"SMTP on {host}:{port}")
        if caps.get("banner"):
            print_info(f"Banner: {str(caps['banner'])[:120]}")
        auth_methods = caps.get("auth_methods") or []
        if auth_methods:
            print_info(f"AUTH methods: {', '.join(auth_methods)}")
        else:
            print_info("No AUTH methods advertised")
        if caps.get("starttls_offered"):
            print_info("STARTTLS offered")
        if caps.get("vrfy_offered"):
            print_warning("VRFY advertised — username harvesting may be possible")
        if caps.get("expn_offered"):
            print_warning("EXPN advertised")

        if bool(self.check_open_relay):
            relay = smtp.probe_open_relay()
            data["open_relay"] = relay
            if relay.get("vulnerable"):
                print_error("Open relay appears to accept external RCPT TO")
            elif relay.get("detected"):
                print_success("Third-party relay test did not indicate open relay")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data