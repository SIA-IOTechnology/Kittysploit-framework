#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Obot open redirect surface (CVE-2026-130765)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Obot CVE-2026-130765 surface",
        "description": (
            "Detects Obot/nanobot UI. Open redirect proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-130765",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-130765"],
        "tags": ["web", "scanner", "obot", "cve-2026-130765"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/obot_cve_2026_130765_open_redirect",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        if "nanobotdark" not in (r.text or ""):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-130765",
            reason="Obot UI detected",
            confidence="medium",
        )
        return True