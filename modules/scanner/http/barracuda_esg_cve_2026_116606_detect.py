#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Barracuda ESG auth bypass surface (CVE-2026-116606) — non-intrusive fingerprint."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Barracuda ESG CVE-2026-116606 surface detect",
        "description": (
            "Fingerprints Barracuda Email Security Gateway UI. "
            "Proof-of-bypass is in auxiliary/exploit modules (changes credentials)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-116606",
        "references": [
            "https://blog.ostorlab.co/barracuda-esg-pre-auth-bypass-cve-2026-116606.html",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-116606",
        ],
        "tags": ["web", "scanner", "barracuda", "auth-bypass", "cve-2026-116606", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/barracuda_esg_cve_2026_116606_auth_bypass",
                ],
            },
        },
    }

    def run(self):
        for path in ("/", "/cgi-mod/index.cgi"):
            r = self.http_request("GET", path, allow_redirects=True)
            if not r:
                continue
            blob = (r.text or "").lower()
            if "barracuda" in blob and (
                "email security" in blob or "password_change.cgi" in blob
            ):
                self.set_info(
                    severity="critical",
                    cve="CVE-2026-116606",
                    reason="Barracuda ESG management surface (use exploit module to verify bypass)",
                    path=path,
                    confidence="medium",
                )
                return True
        return False