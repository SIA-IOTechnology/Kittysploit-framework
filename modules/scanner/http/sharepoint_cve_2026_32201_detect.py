#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SharePoint spoofing version gate (CVE-2026-32201)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.sharepoint.version import sharepoint_version_from_headers, sharepoint_vulnerable


class Module(Scanner, Http_client):
    __info__ = {
        "name": "SharePoint CVE-2026-32201 version detect",
        "description": "Flags SharePoint builds in CVE-2026-32201 spoofing advisory ranges.",
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-32201",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-32201"],
        "tags": ["web", "scanner", "sharepoint", "cve-2026-32201"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) not in (200, 302, 401):
            return False
        ver = sharepoint_version_from_headers(str(r.headers))
        if not ver:
            return False
        if not sharepoint_vulnerable(ver, "cve-2026-32201"):
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-32201",
            reason=f"SharePoint {ver} in CVE-2026-32201 range",
            version=ver,
            confidence="high",
        )
        return True