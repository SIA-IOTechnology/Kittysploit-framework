#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Elementor Forms DnD upload <= 1.6.0 surface (CVE-2026-18351)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress

_README = "/wp-content/plugins/drag-and-drop-file-upload-for-elementor-forms/readme.txt"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Elementor DnD Upload CVE-2026-18351 surface",
        "description": (
            "Detects vulnerable plugin version and elementor_file_upload nonce. "
            "PHP upload proof is in the exploit module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-18351",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-18351"],
        "tags": ["web", "scanner", "wordpress", "elementor", "cve-2026-18351", "kev"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/wp_elementor_dnd_upload_cve_2026_18351_upload",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", _README, allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = (r.text or "").lower()
        if "drag and drop file upload for elementor forms" not in body:
            return False
        m = re.search(r"(?im)^stable tag:\s*([0-9.]+(?:\.[0-9]+)?)", r.text or "")
        if m and Wordpress.wp_version_to_tuple(m.group(1)) > Wordpress.wp_version_to_tuple(
            "1.6.0"
        ):
            return False
        home = self.http_request("GET", "/", allow_redirects=True)
        if not home or not re.search(
            r'elementor_file_upload\s*=\s*\{\s*"nonce":"[a-f0-9]{10}"',
            home.text or "",
        ):
            self.set_info(
                severity="critical",
                cve="CVE-2026-18351",
                reason="Vulnerable DnD plugin without front-end nonce",
                confidence="medium",
            )
            return True
        self.set_info(
            severity="critical",
            cve="CVE-2026-18351",
            reason="DnD Elementor upload handler exposed",
            confidence="high",
        )
        return True