#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-159580 — Argo CD ApplicationSet PR generator secret exfiltration."""

import json
import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-159580"
    _VULN_LOW = (2, 8, 0)
    _VULN_HIGH = (2, 9, 99)

    @staticmethod
    def _parse_semver3(token: str) -> Optional[Tuple[int, int, int]]:
        match = re.search(r"v?(\d+)\.(\d+)\.(\d+)", token or "", re.I)
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _argocd_version_in_range(cls, version: Tuple[int, int, int]) -> bool:
        if version < cls._VULN_LOW:
            return False
        if version >= (2, 10, 0):
            return False
        return cls._VULN_LOW <= version <= cls._VULN_HIGH

    __info__ = {
        "name": "Argo CD CVE-2026-159580 detect",
        "description": (
            "Flags Argo CD 2.8.0–2.9.x where ApplicationSet pull-request generators may "
            "bypass SCM provider allowlists (Bitbucket Cloud / Azure DevOps), enabling "
            "secret exfiltration via tokenRef when a user can manage ApplicationSets."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-159580",
            "https://pocindex.io/CVE-2026-159580",
        ],
        "tags": ["argocd", "kubernetes", "gitops", "secret-leak", "cve-2026-159580"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "exploit_paths"],
            "chain": {"suggested_followups": ["scanner/http/argocd_detect"]},
        },
    }

    port = OptPort(443, "Argo CD HTTPS port", required=False)
    ssl = OptBool(True, "Use HTTPS", required=False, advanced=True)

    def _fetch_argocd_version(self) -> str:
        for path in ("/api/v1/version", "/api/version"):
            resp = self.http_request("GET", path, allow_redirects=False)
            if not resp or int(resp.status_code or 0) != 200:
                continue
            try:
                data = resp.json()
            except (json.JSONDecodeError, AttributeError):
                data = {}
            if isinstance(data, dict):
                for key in ("Version", "version", "argocd"):
                    val = data.get(key)
                    if val:
                        return str(val)
            match = re.search(r"v?(\d+\.\d+\.\d+)", resp.text or "")
            if match:
                return match.group(0)
        return ""

    def run(self):
        version = self._fetch_argocd_version()
        if not version:
            resp = self.http_request("GET", "/login", allow_redirects=True)
            body = (resp.text or "").lower() if resp else ""
            if "argocd" not in body and "argo cd" not in body:
                return False
            self.set_info(
                severity="medium",
                cve=self.CVE_ID,
                reason="Argo CD UI detected; confirm version is 2.8.0–2.9.x",
                confidence="low",
            )
            return True
        parsed = self._parse_semver3(version)
        if not parsed or not self._argocd_version_in_range(parsed):
            return False
        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason=f"Argo CD {version} in ApplicationSet PR generator secret-exfil range",
            confidence="high",
        )
        return True