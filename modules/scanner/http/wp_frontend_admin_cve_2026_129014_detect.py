#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Frontend Admin change_form surface (CVE-2026-129014)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Frontend Admin CVE-2026-129014 surface detect",
        "description": (
            "Extracts ACF frontend form nonce and form key from homepage. "
            "change_form proof in auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-129014",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-129014"],
        "tags": ["web", "scanner", "wordpress", "cve-2026-129014"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_frontend_admin_cve_2026_129014_change_form",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/", allow_redirects=True)
        if not r or int(r.status_code or 0) != 200:
            return False
        body = r.text or ""
        if "acf-frontend-form-element" not in body:
            return False
        if not re.search(r'"nonce":"[a-f0-9]{10}","acf_version"', body):
            return False
        if not re.search(r'data-id="form_[a-z0-9]+"', body):
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-129014",
            reason="Frontend Admin ACF form config exposed",
            confidence="high",
        )
        return True