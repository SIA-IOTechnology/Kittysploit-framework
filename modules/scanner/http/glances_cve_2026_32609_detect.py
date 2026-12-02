#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Glances API args disclosure surface (CVE-2026-32609)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Glances CVE-2026-32609 surface",
        "description": (
            "Detects Glances /api/4/args route. "
            "SNMP community disclosure is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-32609",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-32609"],
        "tags": ["web", "scanner", "glances", "cve-2026-32609"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/glances_cve_2026_32609_args_leak",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/api/4/args", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        if '"snmp_user"' not in (r.text or ""):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-32609",
            reason="Glances args API exposed",
            confidence="medium",
        )
        return True