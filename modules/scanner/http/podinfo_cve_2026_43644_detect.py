#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""podinfo echo XSS surface (CVE-2026-43644)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "podinfo CVE-2026-43644 surface",
        "description": (
            "Fingerprints podinfo /api/info. "
            "Reflected XSS via /api/echo is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-43644",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-43644"],
        "tags": ["web", "scanner", "podinfo", "xss", "cve-2026-43644"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/podinfo_cve_2026_43644_echo_xss",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/api/info", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        ct = str(r.headers.get("Content-Type", "")).lower()
        needed = ('"hostname"', '"goos"', '"num_goroutine"')
        if "json" not in ct or not all(n in body for n in needed):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-43644",
            reason="podinfo /api/info identified",
            confidence="high",
        )
        return True