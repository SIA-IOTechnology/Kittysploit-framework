#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Hoppscotch onboarding config surface (CVE-2026-44478)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Hoppscotch CVE-2026-44478 surface",
        "description": (
            "Detects Hoppscotch backend onboarding config routes. "
            "Empty-token secret disclosure is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-44478",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-44478"],
        "tags": ["web", "scanner", "hoppscotch", "cve-2026-44478"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/hoppscotch_cve_2026_44478_onboarding_leak",
                ],
            },
        },
    }

    def run(self):
        for path in ("/v1/onboarding/config", "/backend/v1/onboarding/config"):
            r = self.http_request("GET", path, allow_redirects=False)
            if not r:
                continue
            sc = int(r.status_code or 0)
            ct = str(r.headers.get("Content-Type", "")).lower()
            if sc == 200 and "json" in ct:
                self.set_info(
                    severity="high",
                    cve="CVE-2026-44478",
                    reason="Hoppscotch onboarding config JSON reachable",
                    path=path,
                    confidence="medium",
                )
                return True
        ui = self.http_request("GET", "/", allow_redirects=False)
        if ui and "hoppscotch" in (ui.text or "").lower():
            self.set_info(
                severity="medium",
                cve="CVE-2026-44478",
                reason="Hoppscotch UI detected",
                confidence="low",
            )
            return True
        return False