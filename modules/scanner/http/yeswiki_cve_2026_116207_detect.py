#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YesWiki Bazar search API SQLi surface (CVE-2026-116207)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "YesWiki CVE-2026-116207 SQLi surface detect",
        "description": (
            "Detects YesWiki forms API JSON responses. "
            "Time-based SQLi proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-116207",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-116207"],
        "tags": ["web", "scanner", "yeswiki", "sqli", "cve-2026-116207"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/yeswiki_cve_2026_116207_sqli_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            "/?api/forms/2/entries&query=test",
            allow_redirects=False,
        )
        if r and int(r.status_code or 0) == 200:
            body = r.text or ""
            ct = str(r.headers.get("Content-Type", "")).lower()
            if "json" in ct and any(m in body for m in ("id_fiche", '"bf_', "html_output")):
                self.set_info(
                    severity="high",
                    cve="CVE-2026-116207",
                    reason="YesWiki Bazar entries API exposed",
                    confidence="medium",
                )
                return True
        home = self.http_request("GET", "/", allow_redirects=False)
        if home and "yeswiki" in (home.text or "").lower():
            self.set_info(
                severity="high",
                cve="CVE-2026-116207",
                reason="YesWiki site (forms API probe manually)",
                confidence="low",
            )
            return True
        return False