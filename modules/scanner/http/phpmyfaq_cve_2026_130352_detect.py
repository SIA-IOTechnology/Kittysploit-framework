#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phpMyFAQ < 4.1.12 private notes API surface (CVE-2026-130352)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "phpMyFAQ CVE-2026-130352 surface detect",
        "description": (
            "Detects phpMyFAQ install. "
            "Editor notes disclosure is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-130352",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-130352"],
        "tags": ["web", "scanner", "phpmyfaq", "cve-2026-130352"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/phpmyfaq_cve_2026_130352_notes_read",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=True)
        if not r or int(r.status_code or 0) != 200:
            return False
        if "phpmyfaq" not in (r.text or "").lower():
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-130352",
            reason="phpMyFAQ installation detected",
            confidence="medium",
        )
        return True