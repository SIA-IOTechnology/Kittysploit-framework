#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dgraph upsert cond DQL injection surface (CVE-2026-41327)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Dgraph CVE-2026-41327 surface",
        "description": (
            "Detects Dgraph browser or /mutate endpoint. "
            "DQL injection proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-41327",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-41327"],
        "tags": ["web", "scanner", "dgraph", "injection", "cve-2026-41327"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/dgraph_cve_2026_41327_dql_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if r and "dgraph" in (r.text or "").lower():
            self.set_info(
                severity="critical",
                cve="CVE-2026-41327",
                reason="Dgraph UI detected",
                confidence="medium",
            )
            return True
        health = self.http_request("GET", "/health", allow_redirects=False)
        if health and int(health.status_code or 0) == 200:
            self.set_info(
                severity="critical",
                cve="CVE-2026-41327",
                reason="Dgraph health endpoint",
                confidence="medium",
            )
            return True
        return False