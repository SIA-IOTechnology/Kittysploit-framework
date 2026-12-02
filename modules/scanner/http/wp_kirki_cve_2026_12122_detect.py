#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Kirki <= 6.0.11 symbol metadata surface (CVE-2026-12122)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress

_README = "/wp-content/plugins/kirki/readme.txt"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Kirki CVE-2026-12122 symbol disclosure surface",
        "description": (
            "Detects Kirki <= 6.0.11. "
            "Symbol metadata probe is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-12122",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-12122"],
        "tags": ["web", "scanner", "wordpress", "kirki", "cve-2026-12122"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_kirki_cve_2026_12122_symbol_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", _README, allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "=== Kirki" not in body and "Freeform Page Builder" not in body:
            return False
        m = re.search(r"Stable tag:\s*([0-9.]+)", body)
        if not m:
            self.set_info(severity="medium", cve="CVE-2026-12122", reason="Kirki detected")
            return True
        ver = m.group(1)
        if Wordpress.wp_version_to_tuple(ver) > Wordpress.wp_version_to_tuple("6.0.11"):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-12122",
            reason=f"Kirki {ver} <= 6.0.11",
            version=ver,
            confidence="high",
        )
        return True