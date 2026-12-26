#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-159640 — Dokploy patch filePath command injection (authenticated)."""

import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-159640"
    _VULN_LOW = (0, 28, 0)
    _VULN_HIGH = (0, 30, 99)

    @staticmethod
    def _parse_semver3(raw: str) -> Optional[Tuple[int, int, int]]:
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _dokploy_version_in_range(cls, version: Tuple[int, int, int]) -> bool:
        return cls._VULN_LOW <= version <= cls._VULN_HIGH

    __info__ = {
        "name": "Dokploy CVE-2026-159640 detect",
        "description": (
            "Detects Dokploy 0.28.0–0.30.x where generateApplyPatchesCommand() "
            "does not sanitize patch filePath (OS command injection when deploying). "
            "Requires authenticated service-create permission to exploit."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-159640",
            "https://pocindex.io/CVE-2026-159640",
        ],
        "tags": ["dokploy", "panel", "injection", "cve-2026-159640"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {"suggested_followups": ["scanner/http/dokploy_detect"]},
        },
    }

    def _fetch_dokploy_version(self) -> str:
        for path in ("/", "/login", "/register", "/api/health"):
            resp = self.http_request("GET", path, allow_redirects=True)
            if not resp or not resp.text:
                continue
            body = resp.text
            for pattern in (
                r'"version"\s*:\s*"([0-9]+\.[0-9]+\.[0-9]+)"',
                r'dokploy[^\d]*v?([0-9]+\.[0-9]+\.[0-9]+)',
            ):
                match = re.search(pattern, body, re.I)
                if match:
                    return match.group(1)
        return ""

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        body = (r.text or "") if r else ""
        if not body or "dokploy" not in body.lower():
            return False
        version = self._fetch_dokploy_version() or "?"
        parsed = self._parse_semver3(version) if version != "?" else None
        likely = self._dokploy_version_in_range(parsed) if parsed is not None else None
        if likely is False:
            self.set_info(
                severity="info",
                cve=self.CVE_ID,
                reason=f"Dokploy {version} appears patched (>= 0.31.0)",
                confidence="medium",
            )
            return False
        sev = "critical" if likely is True else "high"
        conf = "high" if likely is True else "low"
        detail = (
            f"Dokploy {version} in 0.28.0–0.30.x patch filePath injection range"
            if likely is True
            else f"Dokploy panel detected ({version}); confirm version < 0.31.0"
        )
        self.set_info(severity=sev, cve=self.CVE_ID, reason=detail, confidence=conf)
        return True