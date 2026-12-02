#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""changedetection.io RSS XSS surface (CVE-2026-29038)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "changedetection.io CVE-2026-29038 RSS surface",
        "description": (
            "Extracts RSS token from UI. "
            "Reflected XSS proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-29038",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-29038"],
        "tags": ["web", "scanner", "changedetection", "xss", "cve-2026-29038"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/changedetection_cve_2026_29038_xss_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "<title>Change Detection" not in body or "rss?token=" not in body:
            return False
        if not re.search(r"rss\?token=([a-f0-9]{32})", body):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-29038",
            reason="changedetection.io RSS feed token exposed",
            confidence="high",
        )
        return True