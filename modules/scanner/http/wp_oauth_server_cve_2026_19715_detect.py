#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WP OAuth Server legacy debug log surface (CVE-2026-19715)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_LOG = "/wp-content/uploads/miniorange-oauth-20-server/error-logs/wp_oauth_server_errors.log"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "WP OAuth Server CVE-2026-19715 log surface",
        "description": (
            "Checks for reachable wp_oauth_server_errors.log. "
            "Token/hash leak proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-19715",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-19715"],
        "tags": ["web", "scanner", "wordpress", "oauth", "cve-2026-19715"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_oauth_server_cve_2026_19715_log_read",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", _LOG, allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-19715",
            reason="WP OAuth Server error log publicly reachable",
            confidence="medium",
        )
        return True