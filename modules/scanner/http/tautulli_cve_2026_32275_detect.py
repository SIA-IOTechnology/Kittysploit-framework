#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tautulli JSONP XSS surface (CVE-2026-32275)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Tautulli CVE-2026-32275 surface",
        "description": (
            "Detects Tautulli API v2. Reflected JSONP XSS proof is in auxiliary."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-32275",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-32275"],
        "tags": ["web", "scanner", "tautulli", "xss", "cve-2026-32275"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/tautulli_cve_2026_32275_jsonp_xss",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            "/api/v2?cmd=docs&callback=kittycb",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        if "kittycb" not in (r.text or ""):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-32275",
            reason="Tautulli JSONP callback reflected",
            confidence="medium",
        )
        return True