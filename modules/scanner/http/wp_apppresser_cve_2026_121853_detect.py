#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AppPresser < 5.0.0 unauth system-info disclosure (CVE-2026-121853)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_PATHS = (
    "/?rest_route=/appp/v1/system-info",
    "/wp-json/appp/v1/system-info",
)


class Module(Scanner, Http_client):
    __info__ = {
        "name": "AppPresser CVE-2026-121853 system-info disclosure detect",
        "description": (
            "Detects CVE-2026-121853: unauthenticated appp/v1/system-info "
            "REST route discloses installed plugin versions."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-121853",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-121853"],
        "tags": ["web", "scanner", "wordpress", "apppresser", "cve-2026-121853"],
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
        for path in _PATHS:
            r = self.http_request("GET", path, allow_redirects=False)
            if not r or int(r.status_code or 0) != 200:
                continue
            body = r.text or ""
            if not re.search(r'"apppresser":"[0-9]+\.[0-9]+', body):
                continue
            ver_m = re.search(r'"apppresser":"([0-9]+\.[0-9]+\.[0-9]+)"', body)
            version = ver_m.group(1) if ver_m else "unknown"
            self.set_info(
                severity="medium",
                cve="CVE-2026-121853",
                reason=f"AppPresser system-info exposed version {version}",
                path=path,
                confidence="high",
            )
            return True
        return False