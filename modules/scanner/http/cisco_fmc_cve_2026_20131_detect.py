#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cisco Secure FMC RCE version gate (CVE-2026-20131)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


def _tuple_ver(ver: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", ver or ""))


def _fmc_vulnerable(ver: str) -> bool:
    t = _tuple_ver(ver)
    if len(t) < 2:
        return False
    ranges = (
        ((6, 4, 0), (7, 0, 8)),
        ((7, 1, 0), (7, 2, 10)),
        ((7, 3, 0), (7, 4, 5)),
        ((7, 6, 0), (7, 6, 4)),
        ((7, 7, 0), (7, 7, 11)),
        ((10, 0, 0), (10, 0, 0)),
    )
    for low, high in ranges:
        lt = t + (0,) * max(0, len(low) - len(t))
        if low <= lt[: len(low)] <= high[: len(low)]:
            return True
    return False


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Cisco FMC CVE-2026-20131 version detect",
        "description": (
            "Detects Firepower/Secure FMC login UI and vulnerable version string."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-20131",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-20131"],
        "tags": ["web", "scanner", "cisco", "fmc", "cve-2026-20131"],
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
        r = self.http_request("GET", "/ui/login", allow_redirects=False)
        if not r or int(r.status_code or 0) not in (200, 302):
            return False
        body = r.text or ""
        if not any(s in body for s in ("Firepower Management Center", "Secure Firewall Management Center")):
            return False
        m = re.search(r"version.\s*:\s*.([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)", body)
        if not m:
            self.set_info(
                severity="critical",
                cve="CVE-2026-20131",
                reason="Cisco FMC UI without parseable version",
                confidence="low",
            )
            return True
        ver = m.group(1)
        if not _fmc_vulnerable(ver):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-20131",
            reason=f"FMC {ver} in advisory range",
            version=ver,
            confidence="high",
        )
        return True