#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MajorDoMo RC command injection surface (CVE-2026-27175)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "MajorDoMo CVE-2026-27175 surface",
        "description": (
            "Detects /rc/ endpoint. Command injection proof is in the exploit module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-27175",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-27175"],
        "tags": ["web", "scanner", "majordomo", "rce", "cve-2026-27175"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/majordomo_cve_2026_27175_rc_rce",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/rc/", allow_redirects=False)
        if r and int(r.status_code or 0) in (200, 401, 403):
            self.set_info(
                severity="critical",
                cve="CVE-2026-27175",
                reason="MajorDoMo /rc/ reachable",
                confidence="medium",
            )
            return True
        home = self.http_request("GET", "/", allow_redirects=False)
        if home and "majordomo" in (home.text or "").lower():
            self.set_info(
                severity="critical",
                cve="CVE-2026-27175",
                reason="MajorDoMo UI detected",
                confidence="low",
            )
            return True
        return False