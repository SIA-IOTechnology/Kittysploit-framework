#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-160087 — authentik federated JWT username-match auth bypass (version gate)."""

import json
import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-160087"
    _CONFIG_PATHS = ("/api/v3/root/config/", "/if/flow/default-authentication-flow/")

    @staticmethod
    def _parse_authentik_version(raw: str) -> Optional[Tuple[int, int, int]]:
        match = re.match(r"^(\d{4})\.(\d+)\.(\d+)", (raw or "").strip())
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _authentik_version_vulnerable(cls, version: str) -> bool:
        parsed = cls._parse_authentik_version(version)
        if not parsed:
            return False
        year, minor, patch = parsed
        if year < 2026:
            return True
        if year > 2026:
            return False
        if minor < 5:
            return True
        if minor == 5 and patch < 9:
            return True
        if minor < 8:
            return False
        if minor == 8 and patch < 7:
            return True
        return False

    __info__ = {
        "name": "Authentik CVE-2026-160087 detect",
        "description": (
            "Detects Authentik and flags versions before 2026.5.9 / 2026.8.7 "
            "(federated OIDC JWT username matching bypass). Exploitation requires "
            "a controllable federated identity source."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-160087",
            "https://pocindex.io/CVE-2026-160087",
        ],
        "tags": ["authentik", "sso", "auth-bypass", "oauth", "cve-2026-160087"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "exploit_paths"],
            "chain": {"suggested_followups": []},
        },
    }

    def _fetch_authentik_version(self) -> str:
        for path in self._CONFIG_PATHS:
            resp = self.http_request("GET", path, allow_redirects=True)
            if not resp or not resp.text:
                continue
            body = resp.text
            if path.startswith("/api/"):
                try:
                    data = json.loads(body)
                    ver = str(data.get("version") or data.get("authentik_version") or "")
                    if ver:
                        return ver
                except json.JSONDecodeError:
                    pass
            match = re.search(
                r'authentik[_-]?version["\']?\s*[:=]\s*["\']?([0-9]{4}\.[0-9]+\.[0-9]+)',
                body,
                re.I,
            )
            if match:
                return match.group(1)
        return ""

    def run(self):
        version = self._fetch_authentik_version()
        if not version:
            r = self.http_request("GET", "/", allow_redirects=True)
            body = (r.text or "").lower() if r else ""
            if "authentik" not in body:
                return False
            self.set_info(
                severity="medium",
                cve=self.CVE_ID,
                reason="Authentik detected; version unknown — check against 2026.5.9 / 2026.8.7",
                confidence="low",
            )
            return True
        if not self._authentik_version_vulnerable(version):
            return False
        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason=f"Authentik {version} in vulnerable range for federated JWT bypass",
            confidence="high",
        )
        return True