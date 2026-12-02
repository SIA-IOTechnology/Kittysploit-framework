#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Serbian Transliterator WP plugin SQLi surface (CVE-2026-39732)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Serbian Transliterator CVE-2026-39732 surface",
        "description": (
            "Checks plugin readme version < 2.5.14. "
            "Boolean SQLi proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-39732",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-39732"],
        "tags": ["web", "scanner", "wordpress", "sqli", "cve-2026-39732", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_serbian_transliteration_cve_2026_39732_sqli",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            "/wp-content/plugins/serbian-transliteration/readme.txt",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        m = re.search(r"(?i)Stable tag:\s*([0-9.]+)", body)
        if not m:
            return False
        ver = m.group(1)
        parts = [int(x) for x in ver.split(".")[:3]]
        while len(parts) < 3:
            parts.append(0)
        vulnerable = parts < [2, 5, 14]
        if not vulnerable:
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-39732",
            reason=f"serbian-transliteration {ver} (< 2.5.14)",
            confidence="high",
        )
        return True