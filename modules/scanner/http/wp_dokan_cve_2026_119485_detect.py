#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dokan Lite <= 5.3.2 vendor product API disclosure (CVE-2026-119485)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Dokan Lite CVE-2026-119485 product disclosure detect",
        "description": (
            "Detects CVE-2026-119485: unauthenticated "
            "/wp-json/dokan/v1/products/latest exposes vendor-only fields."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-119485",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-119485"],
        "tags": ["web", "scanner", "wordpress", "dokan", "cve-2026-119485"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            "/wp-json/dokan/v1/products/latest",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if '"edit_url":"h' not in body or '"row_actions":[' not in body:
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-119485",
            reason="Dokan products/latest leaks vendor edit metadata",
            confidence="high",
        )
        return True