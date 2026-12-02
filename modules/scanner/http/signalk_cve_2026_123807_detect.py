#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Signal K Server path traversal surface (CVE-2026-123807)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Signal K Server CVE-2026-123807 surface detect",
        "description": (
            "Detects signalk-server v2 API. "
            "package.json read proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-123807",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-123807"],
        "tags": ["web", "scanner", "signalk", "cve-2026-123807"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/signalk_cve_2026_123807_path_read",
                ],
            },
        },
    }

    def run(self):
        for path in ("/signalk/v2/api/", "/signalk/"):
            r = self.http_request("GET", path, allow_redirects=False)
            if not r:
                continue
            if int(r.status_code or 0) in (200, 401, 403):
                blob = (r.text or "").lower()
                if "signalk" in blob or "signalk-server" in blob:
                    self.set_info(
                        severity="high",
                        cve="CVE-2026-123807",
                        reason="Signal K HTTP API exposed",
                        path=path,
                        confidence="medium",
                    )
                    return True
        return False