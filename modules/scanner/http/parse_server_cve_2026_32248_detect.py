#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Parse Server authData bypass surface (CVE-2026-32248)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Parse Server CVE-2026-32248 surface",
        "description": (
            "Detects /parse/health OK. "
            "Anonymous authData object-id bypass is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-32248",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-32248"],
        "tags": ["web", "scanner", "parse-server", "cve-2026-32248"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/parse_server_cve_2026_32248_auth_bypass",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/parse/health", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        if '"status":"ok"' not in (r.text or ""):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-32248",
            reason="Parse Server health endpoint",
            confidence="medium",
        )
        return True