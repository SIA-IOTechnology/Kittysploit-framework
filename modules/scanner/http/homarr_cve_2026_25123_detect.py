#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Homarr widget SSRF surface (CVE-2026-25123)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Homarr CVE-2026-25123 SSRF surface",
        "description": (
            "Detects Homarr trpc widget.app.ping route. "
            "SSRF proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-25123",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-25123"],
        "tags": ["web", "scanner", "homarr", "ssrf", "cve-2026-25123"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/homarr_cve_2026_25123_ssrf_probe",
                ],
            },
        },
    }

    def run(self):
        path = (
            "/api/trpc/widget.app.ping?batch=1"
            "&input=%7B%220%22%3A%7B%22json%22%3A%7B%7D%7D%7D"
        )
        r = self.http_request("GET", path, headers={"Accept": "application/json"})
        if r and int(r.status_code or 0) == 200:
            self.set_info(
                severity="high",
                cve="CVE-2026-25123",
                reason="Homarr widget.app.ping reachable",
                confidence="medium",
            )
            return True
        return False