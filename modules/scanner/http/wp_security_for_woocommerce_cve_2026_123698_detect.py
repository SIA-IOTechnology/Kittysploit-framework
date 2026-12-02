#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Security For WooCommerce <= 1.0.16 settings disclosure (CVE-2026-123698)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_INFO_PATHS = (
    "/wp-json/ultimate-security-for-woocommerce/v1/plugin-info",
    "/?rest_route=/ultimate-security-for-woocommerce/v1/plugin-info",
)
_OPTIONS_PATHS = (
    "/wp-json/ultimate-security-for-woocommerce/v1/options",
    "/?rest_route=/ultimate-security-for-woocommerce/v1/options",
)


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Security For WooCommerce CVE-2026-123698 settings disclosure detect",
        "description": (
            "Detects CVE-2026-123698: unauthenticated REST plugin-info and "
            "options routes leak Security for WooCommerce configuration."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-123698",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-123698"],
        "tags": ["web", "scanner", "wordpress", "woocommerce", "cve-2026-123698"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    def _first_ok(self, paths: tuple[str, ...]) -> str | None:
        for path in paths:
            r = self.http_request("GET", path, allow_redirects=False)
            if r and int(r.status_code or 0) == 200:
                return r.text or ""
        return None

    def run(self):
        info = self._first_ok(_INFO_PATHS)
        if not info:
            return False
        info_l = info.lower()
        if "ultimate security for woocommerce" not in info_l or '"version"' not in info_l:
            return False
        opts = self._first_ok(_OPTIONS_PATHS)
        if not opts:
            return False
        opts_l = opts.lower()
        needed = (
            "security-for-woocommerce",
            "allow-only-traffic-from-this-country",
            "password-policies",
        )
        if not all(n in opts_l for n in needed):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-123698",
            reason="Ultimate Security for WooCommerce REST options exposed",
            confidence="high",
        )
        return True