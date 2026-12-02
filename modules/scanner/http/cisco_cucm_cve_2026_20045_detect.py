#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cisco Unified CM UDS version gate (CVE-2026-20045)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


def _vuln_cucm(ver: str) -> bool:
    parts = [int(x) for x in re.findall(r"\d+", ver)]
    if len(parts) < 2:
        return False
    major, minor = parts[0], parts[1]
    if major == 12 and minor >= 5:
        return True
    if major == 14 and minor == 0:
        patch = parts[2] if len(parts) > 2 else 0
        build = parts[3] if len(parts) > 3 else 0
        if patch == 0 and build < 15900:
            return True
        if patch == 0 and build == 0 and len(parts) < 4:
            return True
    if major == 15 and minor == 0:
        build = parts[3] if len(parts) > 3 else 0
        if build < 14900:
            return True
    return major >= 12 and major < 14


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Cisco CUCM CVE-2026-20045 version detect",
        "description": (
            "Reads /cucm-uds/version and matches vulnerable CUCM release ranges."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-20045",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-20045"],
        "tags": ["web", "scanner", "cisco", "cucm", "cve-2026-20045"],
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
        r = self.http_request(
            "GET",
            "/cucm-uds/version",
            headers={"Accept": "application/xml"},
            allow_redirects=True,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "<versionInformation" not in body or "<version>" not in body:
            return False
        m = re.search(r"<version>([0-9.]+)", body)
        if not m:
            return False
        ver = m.group(1)
        if not _vuln_cucm(ver):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-20045",
            reason=f"CUCM {ver} in affected range",
            version=ver,
            confidence="medium",
        )
        return True