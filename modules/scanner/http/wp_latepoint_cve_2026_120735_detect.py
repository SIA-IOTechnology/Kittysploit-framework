#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LatePoint <= 5.7.7 invoice SQLi surface (CVE-2026-120735)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress

_PLUGIN = "latepoint"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "LatePoint CVE-2026-120735 surface detect",
        "description": (
            "Detects LatePoint plugin and version <= 5.7.7. "
            "Invoice HTML read: auxiliary; account takeover: CVE-2026-118066 exploit."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-120735",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-120735"],
        "tags": ["web", "scanner", "wordpress", "latepoint", "cve-2026-120735", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_latepoint_cve_2026_120735_invoice_read",
                    "exploits/multi/http/latepoint_cve_2026_118066_takeover",
                ],
            },
        },
    }

    def run(self):
        readme = self.http_request(
            "GET",
            f"/wp-content/plugins/{_PLUGIN}/readme.txt",
            allow_redirects=False,
        )
        if not readme or int(readme.status_code or 0) != 200:
            ajax = self.http_request(
                "GET",
                "/wp-admin/admin-ajax.php?action=latepoint_route_call",
                allow_redirects=False,
            )
            if not ajax or "latepoint" not in (ajax.text or "").lower():
                return False
            self.set_info(
                severity="high",
                cve="CVE-2026-120735",
                reason="LatePoint AJAX surface detected (version unknown)",
                confidence="low",
            )
            return True
        m = re.search(r"(?i)Stable tag:\s*([0-9.]+)", readme.text or "")
        version = m.group(1) if m else ""
        if version and Wordpress.wp_version_to_tuple(version) > Wordpress.wp_version_to_tuple(
            "5.7.7"
        ):
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-120735",
            reason=f"LatePoint {version or 'detected'} in vulnerable range",
            version=version or "unknown",
            confidence="medium" if version else "low",
        )
        return True