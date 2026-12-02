#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Craft CMS GraphQL sites-scope bypass surface (CVE-2026-124426)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Craft CMS CVE-2026-124426 GraphQL surface detect",
        "description": (
            "Detects Craft CMS GraphQL endpoint. "
            "Localized eager-load bypass proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-124426",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-124426"],
        "tags": ["web", "scanner", "craftcms", "graphql", "cve-2026-124426"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/craftcms_cve_2026_124426_graphql_bypass",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "POST",
            "/actions/graphql/api",
            headers={"Content-Type": "application/json"},
            data='{"query":"{ __typename }"}',
            allow_redirects=False,
        )
        headers = str(r.headers) if r else ""
        if "Craft CMS" in headers or (r and int(r.status_code or 0) in (200, 400)):
            self.set_info(
                severity="high",
                cve="CVE-2026-124426",
                reason="Craft GraphQL endpoint reachable",
                confidence="medium",
            )
            return True
        return False