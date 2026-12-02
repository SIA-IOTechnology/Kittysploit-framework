#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Apache SkyWalking debug config surface (CVE-2026-30778)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "SkyWalking CVE-2026-30778 surface",
        "description": (
            "Detects /debugging/config/dump. "
            "Storage password leak is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-30778",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-30778"],
        "tags": ["web", "scanner", "skywalking", "cve-2026-30778"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/skywalking_cve_2026_30778_config_dump",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/debugging/config/dump", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "storage.provider=" not in body or "core.default.restPort=" not in body:
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-30778",
            reason="SkyWalking config dump exposed",
            confidence="medium",
        )
        return True