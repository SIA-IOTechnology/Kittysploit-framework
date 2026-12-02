#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Backdrop CMS temporary config export disclosure (CVE-2026-104476)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Backdrop CMS CVE-2026-104476 config archive disclosure detect",
        "description": (
            "Detects CVE-2026-104476: unauthenticated GET of "
            "/system/temporary/config.tar.gz returns a gzip config export."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-104476",
        "references": [
            "https://backdropcms.org/security/backdrop-sa-core-2026-006",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-104476",
        ],
        "tags": ["web", "scanner", "backdrop", "disclosure", "cve-2026-104476"],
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
            "/system/temporary/config.tar.gz",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        hdr = str(r.headers.get("Content-Disposition", ""))
        if 'attachment; filename="config.tar.gz"' not in hdr:
            return False
        raw = r.content or b""
        if len(raw) < 3 or raw[:3] != b"\x1f\x8b\x08":
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-104476",
            reason="Backdrop CMS exposes leftover configuration export archive",
            confidence="high",
        )
        return True