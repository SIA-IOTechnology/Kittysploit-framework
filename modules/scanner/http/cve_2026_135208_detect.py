#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Kerberos Agent < 3.14.4 — hard-coded JWT secret auth bypass (CVE-2026-135208)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_MARKERS = ("kerberos agent", "kerberos-io", "kerberos.io/agent")


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Kerberos Agent CVE-2026-135208 JWT auth bypass detect",
        "description": (
            "Kerberos Agent before 3.14.4 falls back to HS256 signing key TOBECHANGED when "
            "AGENT_JWT_SECRET is unset, allowing forged administrator tokens (CVE-2026-135208)."
        ),
        "author": ["KittySploit Team", "s4e-io/nuclei-templates"],
        "severity": "critical",
        "cve": "CVE-2026-135208",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-135208",
            "https://github.com/kerberos-io/agent/security/advisories/GHSA-3c52-7fc8-c39j",
            "https://github.com/kerberos-io/agent/releases/tag/v3.14.4",
        ],
        "tags": [
            "web",
            "scanner",
            "cve",
            "cve-2026-135208",
            "kerberos-agent",
            "jwt",
            "auth-bypass",
            "iot",
            "camera",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [],
            },
        },
    }

    def run(self):
        for path in ("/", "/login", "/api"):
            resp = self.http_request("GET", path, allow_redirects=True)
            if not resp or int(resp.status_code or 0) >= 500:
                continue
            body = (resp.text or "").lower()
            title = str(resp.headers.get("Server", "")).lower()
            if any(m in body or m in title for m in _MARKERS):
                self.set_info(
                    severity="critical",
                    cve="CVE-2026-135208",
                    reason="Kerberos Agent panel/API reachable — verify JWT secret not TOBECHANGED",
                    path=path,
                    confidence="medium",
                )
                return True
        return False