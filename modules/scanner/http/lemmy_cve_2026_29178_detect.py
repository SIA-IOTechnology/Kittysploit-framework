#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lemmy pictrs SSRF surface (CVE-2026-29178)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Lemmy CVE-2026-29178 SSRF surface",
        "description": (
            "Detects Lemmy via nodeinfo. "
            "pictrs proxy SSRF proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-29178",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-29178"],
        "tags": ["web", "scanner", "lemmy", "ssrf", "cve-2026-29178"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/lemmy_cve_2026_29178_ssrf_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/nodeinfo/2.0.json", allow_redirects=True)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        ct = str(r.headers.get("Content-Type", "")).lower()
        if "json" not in ct or '"software":{"name":"lemmy"' not in body:
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-29178",
            reason="Lemmy instance confirmed",
            confidence="high",
        )
        return True