#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Copyparty setck XSS surface (CVE-2026-27948)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Copyparty CVE-2026-27948 XSS surface",
        "description": (
            "Detects copyparty file server. "
            "Reflected XSS proof is in the auxiliary module (safe marker)."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-27948",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-27948"],
        "tags": ["web", "scanner", "copyparty", "xss", "cve-2026-27948"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/copyparty_cve_2026_27948_xss_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        if "copyparty" not in (r.text or "").lower() and " o7" not in (r.text or ""):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-27948",
            reason="Copyparty HTTP surface",
            confidence="medium",
        )
        return True