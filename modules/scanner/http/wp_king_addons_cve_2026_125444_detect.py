#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""King Addons Elementor faceted filter surface (CVE-2026-125444)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "King Addons CVE-2026-125444 surface detect",
        "description": (
            "Detects KingAddonsFacetedFilters nonce on front page. "
            "Arbitrary widget AJAX proof in auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-125444",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-125444"],
        "tags": ["web", "scanner", "wordpress", "cve-2026-125444"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_king_addons_cve_2026_125444_ajax_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=True)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "KingAddonsFacetedFilters" not in body:
            return False
        if not re.search(
            r'KingAddonsFacetedFilters = \{"ajaxUrl":"[^"]*","action":"king_addons_faceted_filters","nonce":"[a-zA-Z0-9]{10}"',
            body,
        ):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-125444",
            reason="King Addons faceted filters config exposed",
            confidence="high",
        )
        return True