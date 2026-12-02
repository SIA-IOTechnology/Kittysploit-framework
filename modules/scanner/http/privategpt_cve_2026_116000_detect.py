#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PrivateGPT UriArtifact ingest SSRF surface (CVE-2026-116000)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "PrivateGPT CVE-2026-116000 surface detect",
        "description": (
            "Detects PrivateGPT HTTP API. "
            "SSRF ingest proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-116000",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-116000"],
        "tags": ["web", "scanner", "privategpt", "ssrf", "cve-2026-116000"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/privategpt_cve_2026_116000_ingest_ssrf",
                ],
            },
        },
    }

    def run(self):
        for path in ("/", "/v1/health"):
            r = self.http_request("GET", path, allow_redirects=False)
            if not r:
                continue
            blob = (r.text or "").lower()
            if "privategpt" in blob or "private-gpt" in blob:
                self.set_info(
                    severity="high",
                    cve="CVE-2026-116000",
                    reason="PrivateGPT API surface",
                    confidence="medium",
                )
                return True
        return False