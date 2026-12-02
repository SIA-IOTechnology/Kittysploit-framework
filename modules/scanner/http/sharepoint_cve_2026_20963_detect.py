#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Microsoft SharePoint insecure deserialization version gate (CVE-2026-20963)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.sharepoint.version import (
    sharepoint_version_from_headers,
    sharepoint_vulnerable,
)


class Module(Scanner, Http_client):
    __info__ = {
        "name": "SharePoint CVE-2026-20963 version detect",
        "description": (
            "Flags MicrosoftSharePointTeamServices header versions in affected "
            "build ranges (deserialization RCE requires auth — no remote exploit here)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-20963",
        "references": [
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20963",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-20963",
        ],
        "tags": ["web", "scanner", "sharepoint", "cve-2026-20963", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) not in (200, 302, 401):
            return False
        headers = str(r.headers)
        if "microsoftsharepointteamservices" not in headers.lower():
            return False
        ver = sharepoint_version_from_headers(headers)
        if not ver:
            self.set_info(
                severity="critical",
                cve="CVE-2026-20963",
                reason="SharePoint server without parseable version header",
                confidence="low",
            )
            return True
        if not sharepoint_vulnerable(ver, "cve-2026-20963"):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-20963",
            reason=f"SharePoint {ver} in CVE-2026-20963 range",
            version=ver,
            confidence="high",
        )
        return True