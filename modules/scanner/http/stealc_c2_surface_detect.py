#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""StealC C2 unsafe X-Forwarded-For / bot API surface (pre-exploit)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.stealc_panel import StealcPanel


class Module(Scanner, Http_client, StealcPanel):
    __info__ = {
        "name": "StealC C2 XFF Trust / Bot Gateway Surface",
        "description": (
            "Checks for StealC v1 /api.php bot check-in and optional v2 gateway "
            "(user-supplied path). Flags exposed bot gateways that accept "
            "attacker-controlled X-Forwarded-For — root cause of published "
            "zero-click RCE chains (Mustafa Oztas, 2026)."
        ),
        "author": ["Mustafa Oztas", "KittySploit Team"],
        "severity": "critical",
        "references": [
            "https://github.com/MustafaOztas/stealc-c2-zero-click-rce",
        ],
        "tags": ["web", "scanner", "stealc", "stealer", "c2", "xff", "unauth"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "cve_indicator"],
            "chain": {
                "suggested_followups": [
                    "exploits/linux/http/stealc_c2_v2_zipslip_rce",
                    "exploits/linux/http/stealc_c2_v1_command_injection_rce",
                ],
            },
        },
    }

    gateway_path = OptString("", "v2 gateway path (e.g. /accb5eb14061dbc3.php)", required=False)

    def run(self):
        findings = []
        if self.probe_v1_bot_api():
            findings.append("v1_bot_api")
        gateway = str(self.gateway_path or "").strip()
        if not gateway:
            gateway = self.discover_v2_gateway_path() or ""
        if gateway:
            token, data = self.v2_create_bot(gateway)
            opcode = str((data or {}).get("opcode") or "").lower()
            if token or opcode == "success":
                findings.append("v2_gateway_create")
            elif opcode == "block":
                findings.append("v2_gateway_encrypted_or_blocked")

        if not findings:
            return False
        self.set_info(
            severity="critical",
            reason="StealC unauthenticated bot gateway surface: " + ", ".join(findings),
            gateway=gateway or None,
            confidence="medium" if "v2_gateway_encrypted" in findings else "high",
        )
        return True