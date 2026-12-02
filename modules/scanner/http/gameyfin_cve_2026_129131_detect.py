#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gameyfin < 2.6.2 Hilla endpoint surface (CVE-2026-129131)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Gameyfin CVE-2026-129131 surface detect",
        "description": (
            "Detects Gameyfin /setup page. "
            "getStats auth bypass is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-129131",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-129131"],
        "tags": ["web", "scanner", "gameyfin", "cve-2026-129131"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/gameyfin_cve_2026_129131_getstats",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/setup", allow_redirects=False)
        if r and int(r.status_code or 0) == 200:
            if "_csrf" in (r.text or "") or "gameyfin" in (r.text or "").lower():
                self.set_info(
                    severity="high",
                    cve="CVE-2026-129131",
                    reason="Gameyfin setup surface",
                    confidence="medium",
                )
                return True
        return False