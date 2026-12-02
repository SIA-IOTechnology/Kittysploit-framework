#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Craft CMS resource-js SSRF surface (CVE-2026-41130)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Craft CMS CVE-2026-41130 surface",
        "description": (
            "Detects Craft CMS. "
            "X-Forwarded-Host SSRF proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-41130",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-41130"],
        "tags": ["web", "scanner", "craftcms", "ssrf", "cve-2026-41130"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/craftcms_cve_2026_41130_resource_js_ssrf",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        powered = str(r.headers.get("X-Powered-By", "")) if r else ""
        if "craft cms" in powered.lower():
            self.set_info(
                severity="medium",
                cve="CVE-2026-41130",
                reason="Craft CMS identified",
                confidence="high",
            )
            return True
        if r and "craft" in (r.text or "").lower()[:4000]:
            self.set_info(
                severity="medium",
                cve="CVE-2026-41130",
                reason="Craft CMS fingerprint",
                confidence="low",
            )
            return True
        return False