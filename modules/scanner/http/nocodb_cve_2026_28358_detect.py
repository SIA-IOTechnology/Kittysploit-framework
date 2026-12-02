#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NocoDB password-forgot user enumeration (CVE-2026-28358)."""

from __future__ import annotations

import secrets

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "NocoDB CVE-2026-28358 user enumeration detect",
        "description": (
            "NocoDB < 0.301.3 returns different responses on /api/v1/auth/password/forgot "
            "for unregistered e-mails (CWE-204)."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-28358",
        "references": [
            "https://github.com/nocodb/nocodb/security/advisories/GHSA-387m-j3p9-3php",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-28358",
        ],
        "tags": ["web", "scanner", "nocodb", "user-enum", "cve-2026-28358"],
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
        email = f"{secrets.token_hex(4)}@{secrets.token_hex(3)}.invalid"
        payload = f'{{"email":"{email}"}}'
        resp = self.http_request(
            "POST",
            "/api/v1/auth/password/forgot",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Referer": "/forgot-password",
            },
            data=payload,
            allow_redirects=False,
        )
        if not resp or int(resp.status_code or 0) != 200:
            return False
        if "application/json" not in str(resp.headers.get("Content-Type", "")).lower():
            return False
        if "Your email has not been registered" not in (resp.text or ""):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-28358",
            reason="NocoDB forgot-password oracle leaks unregistered e-mail message",
            path="/api/v1/auth/password/forgot",
            confidence="high",
        )
        return True