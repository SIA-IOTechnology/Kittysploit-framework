#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Gogs <= 0.13.3 attachment upload surface (CVE-2026-25242)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Gogs CVE-2026-25242 attachment surface",
        "description": (
            "Detects Gogs with CSRF cookie. "
            "Unauth attachment upload proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-25242",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-25242"],
        "tags": ["web", "scanner", "gogs", "cve-2026-25242"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/gogs_cve_2026_25242_attachment_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        if "_csrf=" not in str(r.headers).lower():
            return False
        if "gogs" not in (r.text or "").lower():
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-25242",
            reason="Gogs with CSRF surface",
            confidence="medium",
        )
        return True