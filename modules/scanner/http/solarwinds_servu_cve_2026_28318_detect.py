#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SolarWinds Serv-U DoS affected version (CVE-2026-28318)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


def _tuple_ver(ver: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", ver or ""))


class Module(Scanner, Http_client):
    __info__ = {
        "name": "SolarWinds Serv-U CVE-2026-28318 version detect",
        "description": (
            "Flags Serv-U Server header versions <= 15.5.4 (DoS advisory)."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-28318",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-28318"],
        "tags": ["web", "scanner", "serv-u", "solarwinds", "cve-2026-28318"],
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
        r = self.http_request("GET", "/", allow_redirects=True)
        if not r:
            return False
        headers = str(r.headers)
        m = re.search(r"Serv-U/([0-9]+\.[0-9]+(?:\.[0-9]+)*)", headers, re.I)
        if not m:
            return False
        ver = m.group(1)
        t = _tuple_ver(ver)
        if len(t) < 2 or t[0] > 15:
            return False
        if t[0] == 15 and len(t) > 1 and t[1] > 5:
            return False
        if t[0] == 15 and len(t) > 2 and t[1] == 5 and t[2] > 4:
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-28318",
            reason=f"Serv-U {ver} in advisory range",
            version=ver,
            confidence="high",
        )
        return True