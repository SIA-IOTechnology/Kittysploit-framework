#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sonarr X-Forwarded-For auth bypass surface (CVE-2026-30975)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Sonarr CVE-2026-30975 surface",
        "description": (
            "Detects Sonarr login redirect or 401 realm. "
            "XFF bypass proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-30975",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-30975"],
        "tags": ["web", "scanner", "sonarr", "cve-2026-30975"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/sonarr_cve_2026_30975_xff_bypass",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r:
            return False
        code = int(r.status_code or 0)
        loc = str(r.headers.get("Location", ""))
        www = str(r.headers.get("WWW-Authenticate", "")).lower()
        if code == 302 and "returnUrl=" in loc:
            self.set_info(severity="high", cve="CVE-2026-30975", reason="Sonarr login gate")
            return True
        if code == 401 and 'realm="sonarr"' in www:
            self.set_info(severity="high", cve="CVE-2026-30975", reason="Sonarr HTTP auth")
            return True
        return False