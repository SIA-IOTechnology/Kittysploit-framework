#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nuxt < 4.6.3 dev runtimeConfig exposure (CVE-2026-119199)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Nuxt CVE-2026-119199 dev runtimeConfig exposure detect",
        "description": (
            "Detects CVE-2026-119199: exposed dev bundle "
            "/_nuxt/.nuxt/dev/index.mjs leaks _inlineRuntimeConfig."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-119199",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-119199"],
        "tags": ["web", "scanner", "nuxt", "disclosure", "cve-2026-119199", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    def run(self):
        home = self.http_request("GET", "/", allow_redirects=True)
        if not home or int(home.status_code or 0) != 200:
            return False
        if "__nuxt" not in (home.text or ""):
            return False
        r = self.http_request(
            "GET",
            "/_nuxt/.nuxt/dev/index.mjs",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        ct = str(r.headers.get("Content-Type", "")).lower()
        body = r.text or ""
        if "javascript" not in ct:
            return False
        if "_inlineRuntimeConfig" not in body or "buildId" not in body:
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-119199",
            reason="Nuxt dev index.mjs exposes inline runtimeConfig",
            confidence="high",
        )
        return True