#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-118028 — Apache Tomcat RewriteValve execution-after-redirect (version gate)."""

import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-118028"

    @staticmethod
    def _parse_tomcat_version(token: str) -> Optional[Tuple[int, int, int]]:
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", token or "")
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @staticmethod
    def _tomcat_version_affected(version: Tuple[int, int, int]) -> bool:
        major, minor, patch = version
        if major == 11 and minor == 0:
            return patch <= 27
        if major == 10 and minor == 1:
            return patch <= 61
        if major == 9 and minor == 0:
            return patch <= 123
        if major == 8 and minor == 5:
            return patch >= 100
        return False

    __info__ = {
        "name": "Apache Tomcat CVE-2026-118028 detect",
        "description": (
            "Flags Apache Tomcat versions affected by RewriteValve [F]/[G]/[R] "
            "execution-after-redirect (EAR). Active confirmation needs a Context "
            "RewriteValve with a blocked path and observable side effect."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-118028",
            "https://pocindex.io/CVE-2026-118028",
        ],
        "tags": ["tomcat", "apache", "rewrite", "ear", "cve-2026-118028"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "exploit_paths"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/tomcat_cve_2026_118028_ear_probe",
                ],
            },
        },
    }

    port = OptPort(8080, "Tomcat HTTP port", required=False)
    ssl = OptBool(False, "Use HTTPS", required=False, advanced=True)

    def _tomcat_version_from_headers(self) -> str:
        for path in ("/", "/docs/"):
            resp = self.http_request("GET", path, allow_redirects=False)
            if not resp:
                continue
            headers = getattr(resp, "headers", None) or {}
            server = str(headers.get("Server") or headers.get("server") or "")
            match = re.search(r"Apache Tomcat/([0-9.]+)", server, re.I)
            if match:
                return match.group(1)
        return ""

    def run(self):
        version = self._tomcat_version_from_headers()
        if not version:
            return False
        parsed = self._parse_tomcat_version(version)
        if parsed is None:
            self.set_info(
                severity="medium",
                cve=self.CVE_ID,
                reason=f"Apache Tomcat/{version} — unknown branch for CVE-2026-118028",
                confidence="low",
            )
            return True
        if not self._tomcat_version_affected(parsed):
            return False
        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason=f"Apache Tomcat/{version} in CVE-2026-118028 affected range",
            confidence="high",
        )
        return True