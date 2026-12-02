#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SiYuan SQL via fullTextSearchBlock surface (CVE-2026-32767)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "SiYuan CVE-2026-32767 surface",
        "description": (
            "Detects SiYuan API. Raw SQL proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-32767",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-32767"],
        "tags": ["web", "scanner", "siyuan", "sqli", "cve-2026-32767"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/siyuan_cve_2026_32767_sql_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if r and "siyuan" in (r.text or "").lower():
            self.set_info(
                severity="critical",
                cve="CVE-2026-32767",
                reason="SiYuan application detected",
                confidence="medium",
            )
            return True
        api = self.http_request("POST", "/api/system/version", data="{}", allow_redirects=False)
        if api and int(api.status_code or 0) == 200:
            self.set_info(severity="critical", cve="CVE-2026-32767", reason="SiYuan API up")
            return True
        return False