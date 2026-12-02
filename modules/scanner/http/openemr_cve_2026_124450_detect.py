#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenEMR FaxSMS disposeDocument file read surface (CVE-2026-124450)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.openemr_cve_2026_24849 import looks_like_openemr_login, openemr_path, LOGIN_PATH


class Module(Scanner, Http_client):
    __info__ = {
        "name": "OpenEMR CVE-2026-124450 FaxSMS LFI surface",
        "description": (
            "Detects OpenEMR login and Fax/SMS module path. "
            "Authenticated file read: exploits/multi/http/openemr_cve_2026_24849_file_read."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-124450",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-124450"],
        "tags": ["web", "scanner", "openemr", "lfi", "cve-2026-124450"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/openemr_cve_2026_24849_file_read",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request(
            "GET",
            openemr_path(self.path or "/", LOGIN_PATH),
            allow_redirects=True,
        )
        if not r or not looks_like_openemr_login(r.text or ""):
            return False
        fax = self.http_request(
            "GET",
            openemr_path(
                self.path or "/",
                "/interface/modules/custom_modules/oe-module-faxsms/messageUI.php",
            ),
            allow_redirects=False,
        )
        if fax and int(fax.status_code or 0) == 200:
            self.set_info(
                severity="high",
                cve="CVE-2026-124450",
                reason="OpenEMR Fax/SMS module reachable (auth required for LFI)",
                confidence="medium",
            )
            return True
        self.set_info(
            severity="medium",
            cve="CVE-2026-124450",
            reason="OpenEMR detected",
            confidence="low",
        )
        return True