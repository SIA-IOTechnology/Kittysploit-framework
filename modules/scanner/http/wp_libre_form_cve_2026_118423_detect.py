#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WP Libre Form upload RCE surface (CVE-2026-118423)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress


class Module(Scanner, Http_client):
    __info__ = {
        "name": "WP Libre Form CVE-2026-118423 surface detect",
        "description": (
            "Detects wp-libre-form markers (wplf_submit). "
            "File upload proof is in the exploit module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-118423",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-118423"],
        "tags": ["web", "scanner", "wordpress", "cve-2026-118423", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/wp_libre_form_cve_2026_118423_upload",
                ],
            },
        },
    }

    def run(self):
        path = "/wp-content/plugins/wp-libre-form/readme.txt"
        r = self.http_request("GET", path, allow_redirects=True)
        if r and int(r.status_code or 0) == 200:
            body = r.text or ""
            if not Wordpress.wp_looks_like_frontend_shell(r, path) and Wordpress.wp_is_valid_plugin_readme(body):
                if "wp-libre-form" in body.lower() or "wplf" in body.lower():
                    self.set_info(
                        severity="critical",
                        cve="CVE-2026-118423",
                        reason="WP Libre Form plugin surface present",
                        confidence="medium",
                    )
                    return True
        return False