#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""File Browser signup privesc surface (CVE-2026-32760)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "File Browser CVE-2026-32760 surface",
        "description": (
            "Probes open /api/signup. "
            "Self-registration admin settings access is in the exploit module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-32760",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-32760"],
        "tags": ["web", "scanner", "filebrowser", "cve-2026-32760"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/filebrowser_cve_2026_32760_signup_privesc",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "POST",
            "/api/signup",
            headers={"Content-Type": "application/json"},
            data='{"username":"probe","password":"probe"}',
            allow_redirects=False,
        )
        if r and int(r.status_code or 0) in (200, 400, 409):
            self.set_info(
                severity="critical",
                cve="CVE-2026-32760",
                reason="File Browser signup API reachable",
                confidence="medium",
            )
            return True
        login = self.http_request("GET", "/login", allow_redirects=False)
        if login and "filebrowser" in (login.text or "").lower():
            self.set_info(
                severity="high",
                cve="CVE-2026-32760",
                reason="File Browser UI detected",
                confidence="low",
            )
            return True
        return False