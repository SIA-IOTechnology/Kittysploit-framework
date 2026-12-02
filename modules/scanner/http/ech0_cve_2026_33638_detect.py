#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Ech0 user list disclosure surface (CVE-2026-33638)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Ech0 CVE-2026-33638 surface",
        "description": (
            "Detects Ech0 app. User list disclosure is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-33638",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-33638"],
        "tags": ["web", "scanner", "ech0", "cve-2026-33638"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/ech0_cve_2026_33638_allusers",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        if "ech0" not in (r.text or "").lower():
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-33638",
            reason="Ech0 application detected",
            confidence="medium",
        )
        return True