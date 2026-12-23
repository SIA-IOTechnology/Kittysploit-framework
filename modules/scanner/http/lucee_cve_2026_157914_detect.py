#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-157914 — Lucee Admin.cfc invoke() missing authentication detect (getlocales preflight)."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.lucee.admin_cfc import Lucee_admin_cfc


class Module(Scanner, Http_client, Lucee_admin_cfc):
    __info__ = {
        "name": "Lucee Admin.cfc Unauth invoke() Detection (CVE-2026-157914)",
        "description": (
            "Read-only detection for CVE-2026-157914 by calling Admin.cfc method=invoke with "
            "action=getlocales and validating the locale struct response (dinosn PoC preflight)."
        ),
        "author": ["KittySploit Team", "dinosn"],
        "severity": "critical",
        "cve": ["CVE-2026-157914"],
        "tags": [
            "web",
            "scanner",
            "lucee",
            "cfml",
            "unauth",
            "rce",
            "cve-2026-157914",
        ],
        "references": [
            "https://github.com/dinosn/CVE-2026-157914",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-157914",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/lucee_cve_2026_157914_rce",
                ],
            },
        },
    }

    admin_path = OptString(
        Lucee_admin_cfc.DEFAULT_ADMIN_REL,
        "Path to Admin.cfc relative to the web root (default /lucee/Admin.cfc)",
        required=False,
    )

    def run(self):
        admin_cfc = self.lucee_admin_cfc_path()
        version = self.lucee_probe_version_banner()
        status, body = self.lucee_invoke_getlocales(timeout=self.lucee_timeout_float())

        if status == 0:
            self.set_info(
                severity="info",
                cve="CVE-2026-157914",
                reason="unreachable Admin.cfc",
                admin_path=admin_cfc,
                confidence="low",
            )
            return False
        if status == 404:
            return False
        if status in (400, 401, 403) or status in (301, 302, 303, 307, 308):
            return False
        if self.is_auth_refusal(status, body):
            return False
        if self.getlocales_ok(status, body):
            reason = "unauthenticated getlocales (missing auth on Admin.cfc::invoke)"
            if version:
                reason += f" — Lucee {version}"
            self.set_info(
                severity="critical",
                cve="CVE-2026-157914",
                reason=reason,
                admin_path=admin_cfc,
                lucee_version=version or "unknown",
                confidence="high",
            )
            return True

        self.set_info(
            severity="info",
            cve="CVE-2026-157914",
            reason=f"getlocales HTTP {status} without expected locale struct",
            admin_path=admin_cfc,
            confidence="medium",
        )
        return False