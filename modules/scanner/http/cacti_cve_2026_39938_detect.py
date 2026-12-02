#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cacti graph_theme LFI surface (CVE-2026-39938)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Cacti CVE-2026-39938 surface",
        "description": (
            "Detects Cacti login panel. "
            "graph_theme LFI proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-39938",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-39938"],
        "tags": ["web", "scanner", "cacti", "lfi", "cve-2026-39938", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/cacti_cve_2026_39938_theme_lfi",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/index.php", allow_redirects=False)
        if not r:
            return False
        body = (r.text or "").lower()
        if "cacti" in body or "login to cacti" in body:
            self.set_info(
                severity="high",
                cve="CVE-2026-39938",
                reason="Cacti installation detected",
                confidence="medium",
            )
            return True
        return False