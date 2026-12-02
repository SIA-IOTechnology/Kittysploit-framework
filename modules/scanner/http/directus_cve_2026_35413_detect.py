#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Directus GraphQL introspection bypass surface (CVE-2026-35413)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Directus CVE-2026-35413 surface",
        "description": (
            "Detects Directus and disabled GraphQL introspection. "
            "SDL leak via server_specs_graphql is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-35413",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-35413"],
        "tags": ["web", "scanner", "directus", "graphql", "cve-2026-35413"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/directus_cve_2026_35413_schema_leak",
                ],
            },
        },
    }

    def run(self):
        intro = self.http_request(
            "GET",
            "/graphql/system?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
            headers={"Accept": "application/json"},
            allow_redirects=False,
        )
        if intro and int(intro.status_code or 0) == 400:
            body = intro.text or ""
            if "GraphQL introspection has been disabled" in body:
                self.set_info(
                    severity="medium",
                    cve="CVE-2026-35413",
                    reason="Directus with introspection disabled",
                    confidence="medium",
                )
                return True
        hdr = self.http_request("GET", "/server/health", allow_redirects=False)
        powered = ""
        if hdr:
            powered = str(hdr.headers.get("X-Powered-By", ""))
        if "directus" in powered.lower():
            self.set_info(
                severity="medium",
                cve="CVE-2026-35413",
                reason="Directus server health endpoint",
                confidence="low",
            )
            return True
        return False