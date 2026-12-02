#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phpMyFAQ empty API token bypass surface (CVE-2026-35672)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "phpMyFAQ CVE-2026-35672 surface",
        "description": (
            "Detects phpMyFAQ REST API. "
            "Empty x-pmf-token auth bypass probe is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-35672",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-35672"],
        "tags": ["web", "scanner", "phpmyfaq", "cve-2026-35672"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/phpmyfaq_cve_2026_35672_token_bypass",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=True)
        if not r or "phpmyfaq" not in (r.text or "").lower():
            return False
        api = self.http_request("GET", "/api/v3.1/version", allow_redirects=False)
        if api and int(api.status_code or 0) in (200, 401, 403):
            self.set_info(
                severity="high",
                cve="CVE-2026-35672",
                reason="phpMyFAQ REST API reachable",
                confidence="medium",
            )
            return True
        self.set_info(
            severity="high",
            cve="CVE-2026-35672",
            reason="phpMyFAQ install detected",
            confidence="low",
        )
        return True