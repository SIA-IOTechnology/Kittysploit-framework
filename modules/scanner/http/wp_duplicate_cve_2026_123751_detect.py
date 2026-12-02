#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WP Duplicate (local-sync) <= 1.1.11 upload RCE surface (CVE-2026-123751)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress

_README = "/wp-content/plugins/local-sync/README.txt"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "WP Duplicate CVE-2026-123751 surface detect",
        "description": (
            "Detects local-sync plugin readme <= 1.1.11. "
            "Upload/RCE proof is in the exploit module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-123751",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-123751"],
        "tags": ["web", "scanner", "wordpress", "cve-2026-123751", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/wp_duplicate_cve_2026_123751_upload",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", _README, allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "WP Duplicate - WordPress Migration Plugin" not in body:
            return False
        m = re.search(r"(?i)Stable tag:\s*([0-9.]+)", body)
        if not m:
            self.set_info(
                severity="high",
                cve="CVE-2026-123751",
                reason="WP Duplicate (local-sync) detected, version unknown",
                confidence="low",
            )
            return True
        version = m.group(1)
        if Wordpress.wp_version_to_tuple(version) > Wordpress.wp_version_to_tuple("1.1.11"):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-123751",
            reason=f"WP Duplicate {version} <= 1.1.11 upload primitive",
            version=version,
            confidence="high",
        )
        return True