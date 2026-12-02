#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CodeChecker Thrift auth bypass surface (CVE-2026-25660)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "CodeChecker CVE-2026-25660 surface",
        "description": (
            "Detects Thrift Authentication API. "
            "Permission bypass proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-25660",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-25660"],
        "tags": ["web", "scanner", "codechecker", "auth-bypass", "cve-2026-25660"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/codechecker_cve_2026_25660_auth_bypass",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "POST",
            "/v6.0/Authentication",
            headers={"Content-Type": "application/x-thrift"},
            data='[1,"getAuthParameters",1,0,{}]',
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        ct = str(r.headers.get("Content-Type", "")).lower()
        body = r.text or ""
        if "thrift" not in ct or "getAuthParameters" not in body:
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-25660",
            reason="CodeChecker Thrift auth API exposed",
            confidence="medium",
        )
        return True