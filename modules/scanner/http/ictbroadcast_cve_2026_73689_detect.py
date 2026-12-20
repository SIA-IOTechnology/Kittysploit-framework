#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-73689 — ICTBroadcast response.php SQLi surface."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.ictbroadcast import Ictbroadcast


class Module(Scanner, Http_client, Ictbroadcast):
    __info__ = {
        "name": "ICTBroadcast CVE-2026-73689 SQLi Detect",
        "description": (
            "Fingerprints ICTBroadcast and checks the response.php sid boolean "
            "oracle (CVE-2026-73689). Patched when package >= 7.3.01 (integer cast)."
        ),
        "author": ["VulnCheck", "KittySploit Team"],
        "severity": "critical",
        "cve": ["CVE-2026-73689"],
        "references": [
            "https://www.vulncheck.com/blog/ictbroadcast-response-php-unauthenticated-sql-injection",
        ],
        "tags": ["web", "scanner", "ictbroadcast", "sqli", "cve-2026-73689"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 5,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/ictbroadcast_cve_2026_73689_sqli_probe",
                    "exploits/linux/http/ictbroadcast_cve_2026_73689_sqli",
                ],
            },
        },
    }

    def run(self):
        ok, reason = self.ictbroadcast_fingerprint()
        if not ok:
            return False

        oracle_ok, oracle_detail = self.webhook_confirm_oracle()
        if not oracle_ok:
            self.set_info(
                severity="info",
                cve="CVE-2026-73689",
                reason=f"ICTBroadcast seen ({reason}) but webhook oracle negative",
                confidence="low",
            )
            return False

        self.set_info(
            severity="critical",
            cve="CVE-2026-73689",
            reason=f"{reason}; {oracle_detail}",
            endpoint="/response.php",
            confidence="high",
        )
        return True