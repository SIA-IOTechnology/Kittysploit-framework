#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Alerta search API SQLi surface (CVE-2026-34400)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Alerta CVE-2026-34400 surface",
        "description": (
            "Detects Alerta REST API. "
            "SQL injection proof on q= is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-34400",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-34400"],
        "tags": ["web", "scanner", "alerta", "sqli", "cve-2026-34400"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/alerta_cve_2026_34400_sqli_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/api/", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "Alerta API" not in body:
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-34400",
            reason="Alerta API identified",
            confidence="high",
        )
        return True