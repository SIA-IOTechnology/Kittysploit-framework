#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Members plugin private site bypass surface (CVE-2026-134748)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Members CVE-2026-134748 bypass surface",
        "description": (
            "Detects Members rescue login form. "
            "Private site bypass proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-134748",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-134748"],
        "tags": ["web", "scanner", "wordpress", "members", "cve-2026-134748"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_members_cve_2026_134748_bypass",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            "/wp-login.php?action=members_rescue",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        if "members_rescue_form" not in (r.text or ""):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-134748",
            reason="Members rescue login endpoint present",
            confidence="high",
        )
        return True