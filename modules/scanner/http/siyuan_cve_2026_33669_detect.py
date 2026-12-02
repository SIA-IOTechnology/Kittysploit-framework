#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SiYuan publishing document read surface (CVE-2026-33669)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "SiYuan CVE-2026-33669 publishing surface",
        "description": (
            "Same publishing API as CVE-2026-33670. "
            "Document content read proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-33669",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-33669"],
        "tags": ["web", "scanner", "siyuan", "exposure", "cve-2026-33669"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/siyuan_cve_2026_33669_doc_read",
                    "scanner/http/siyuan_cve_2026_33670_detect",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if r and "siyuan" in (r.text or "").lower():
            self.set_info(
                severity="high",
                cve="CVE-2026-33669",
                reason="SiYuan publishing target candidate",
                confidence="low",
            )
            return True
        return False