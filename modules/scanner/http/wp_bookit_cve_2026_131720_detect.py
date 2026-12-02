#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BookIt <= 2.6.0.8 Stripe settings leak surface (CVE-2026-131720)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "BookIt CVE-2026-131720 surface detect",
        "description": (
            "Detects BookIt calendar pages in REST search. "
            "Stripe secret in Vue prop: auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-131720",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-131720"],
        "tags": ["web", "scanner", "wordpress", "bookit", "cve-2026-131720"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_bookit_cve_2026_131720_stripe_leak",
                ],
            },
        },
    }

    def run(self):
        for path in (
            "/wp-json/wp/v2/pages?search=bookit&per_page=5",
            "/wp-json/wp/v2/posts?search=bookit&per_page=5",
        ):
            r = self.http_request("GET", path, allow_redirects=False)
            if r and int(r.status_code or 0) == 200 and "bookit-app" in (r.text or ""):
                self.set_info(
                    severity="critical",
                    cve="CVE-2026-131720",
                    reason="BookIt Vue calendar block in REST content",
                    confidence="medium",
                )
                return True
        return False