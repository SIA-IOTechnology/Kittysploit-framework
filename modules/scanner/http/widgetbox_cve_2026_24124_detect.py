#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Widgetbox trpc SSRF surface (CVE-2026-24124)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Widgetbox CVE-2026-24124 SSRF surface",
        "description": (
            "Detects widget.app.ping trpc route. "
            "Localhost fetch error oracle is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-24124",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-24124"],
        "tags": ["web", "scanner", "widgetbox", "ssrf", "cve-2026-24124"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/widgetbox_cve_2026_24124_ssrf_probe",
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
        if r and int(r.status_code or 0) == 200 and "application/json" in str(
            r.headers.get("Content-Type", "")
        ).lower():
            self.set_info(
                severity="high",
                cve="CVE-2026-24124",
                reason="Widgetbox trpc ping endpoint reachable",
                confidence="medium",
            )
            return True
        return False