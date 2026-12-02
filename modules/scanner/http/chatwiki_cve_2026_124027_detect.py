#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ChatWiki < 2.10.0 tenant disclosure surface (CVE-2026-124027)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "ChatWiki CVE-2026-124027 surface detect",
        "description": (
            "Detects ChatWiki /manage API routes. "
            "Cross-tenant page disclosure is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-124027",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-124027"],
        "tags": ["web", "scanner", "chatwiki", "cve-2026-124027"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/chatwiki_cve_2026_124027_document_read",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            "/manage/getLibFileInfo?id=1",
            allow_redirects=False,
        )
        if r and int(r.status_code or 0) in (200, 401):
            body = r.text or ""
            if "chatwiki" in body.lower() or '"res"' in body:
                self.set_info(
                    severity="high",
                    cve="CVE-2026-124027",
                    reason="ChatWiki manage API responded",
                    confidence="medium",
                )
                return True
        return False