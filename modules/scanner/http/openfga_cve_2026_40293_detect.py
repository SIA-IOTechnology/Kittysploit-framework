#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenFGA playground API key disclosure surface (CVE-2026-40293)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "OpenFGA CVE-2026-40293 surface",
        "description": (
            "Detects OpenFGA embedded playground. "
            "Preshared API key leak is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-40293",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-40293"],
        "tags": ["web", "scanner", "openfga", "cve-2026-40293"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/openfga_cve_2026_40293_playground_key",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/playground", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "Embedded Playground" not in body:
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-40293",
            reason="OpenFGA playground exposed",
            confidence="medium",
        )
        return True