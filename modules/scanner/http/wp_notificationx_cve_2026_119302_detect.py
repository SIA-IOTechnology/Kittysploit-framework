#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NotificationX < 3.3.7 unauthenticated preview (CVE-2026-119302)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress

_README = "/wp-content/plugins/notificationx/README.txt"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "NotificationX CVE-2026-119302 unauth preview detect",
        "description": (
            "Detects CVE-2026-119302: nx-preview=1 POST returns notification "
            "wrapper markup on vulnerable NotificationX versions."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-119302",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-119302"],
        "tags": ["web", "scanner", "wordpress", "cve-2026-119302"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    def run(self):
        readme = self.http_request("GET", _README, allow_redirects=False)
        if not readme or int(readme.status_code or 0) != 200:
            return False
        m = re.search(
            r"(?i)Stable tag:\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
            readme.text or "",
        )
        if not m:
            return False
        version = m.group(1)
        if Wordpress.wp_version_to_tuple(version) >= Wordpress.wp_version_to_tuple("3.3.7"):
            return False
        r = self.http_request(
            "POST",
            "/",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data="nx-preview=1",
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        ct = str(r.headers.get("Content-Type", "")).lower()
        body = r.text or ""
        if "text/html" not in ct:
            return False
        if ".notificationx-woo-shortcode-inline-wrapper >" not in body:
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-119302",
            reason=f"NotificationX {version} nx-preview markup exposed",
            confidence="high",
        )
        return True