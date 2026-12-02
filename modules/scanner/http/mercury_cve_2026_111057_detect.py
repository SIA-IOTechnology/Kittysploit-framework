#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Mercury 3.0.0–3.2.3 unauthenticated /api/terminals (CVE-2026-111057)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Mercury CVE-2026-111057 unauthenticated terminal API detect",
        "description": (
            "Detects CVE-2026-111057: Mercury dashboard exposes unauthenticated "
            "JSON terminal list at /api/terminals."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-111057",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-111057"],
        "tags": ["web", "scanner", "mercury", "auth-bypass", "cve-2026-111057", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "exploit_paths"],
        },
    }

    def run(self):
        home = self.http_request("GET", "/", allow_redirects=False)
        if not home or int(home.status_code or 0) != 200:
            return False
        if "--mercury-" not in (home.text or ""):
            return False
        r = self.http_request("GET", "/api/terminals", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        ct = str(r.headers.get("Content-Type", "")).lower()
        body = r.text or ""
        if "json" not in ct:
            return False
        if not re.match(r"^\s*\[", body):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-111057",
            reason="Mercury /api/terminals returns terminal list without auth",
            confidence="high",
        )
        return True