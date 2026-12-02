#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Traefik CVE-2026-65600 ReplacePathRegex auth bypass — version detect."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_VERSION_RE = re.compile(r'"[Vv]ersion"\s*:\s*"?v?(\d+)\.(\d+)\.(\d+)"?')


def _traefik_vulnerable(major: int, minor: int, patch: int) -> bool:
    if major < 2:
        return False
    if major == 2:
        return minor < 11 or (minor == 11 and patch <= 51)
    if major == 3:
        if minor < 6:
            return True
        if minor == 6:
            return patch <= 22
        if minor == 7:
            return patch <= 6
    return False


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Traefik CVE-2026-65600 vulnerable build detect",
        "description": (
            "Passive detection on /api/version for Traefik builds affected by "
            "CVE-2026-65600 (ReplacePathRegex auth bypass)."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-65600",
        "references": [
            "https://github.com/traefik/traefik/security/advisories/GHSA-cxjq-mrr5-89rv",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-65600",
        ],
        "tags": ["web", "scanner", "traefik", "auth-bypass", "cve-2026-65600", "vkev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    def run(self):
        resp = self.http_request("GET", "/api/version", allow_redirects=False)
        if not resp or int(resp.status_code or 0) != 200:
            return False
        body = resp.text or ""
        if '"Version"' not in body and '"version"' not in body:
            return False
        m = _VERSION_RE.search(body)
        if not m:
            return False
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if not _traefik_vulnerable(major, minor, patch):
            return False
        ver = f"{major}.{minor}.{patch}"
        self.set_info(
            severity="high",
            cve="CVE-2026-65600",
            reason=f"Traefik {ver} in CVE-2026-65600 affected range",
            path="/api/version",
            version=ver,
            confidence="high",
        )
        return True