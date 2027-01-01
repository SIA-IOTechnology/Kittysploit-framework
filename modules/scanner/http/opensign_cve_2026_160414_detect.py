#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-160414 — OpenSign exposure fingerprint (passive)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "OpenSign CVE-2026-160414 detect",
        "description": (
            "Passive OpenSign panel fingerprint for CVE-2026-160414 (contact "
            "accounts may use email-as-default-password). Confirm with "
            "auxiliary/admin/http/opensign_cve_2026_160414_contact_takeover."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": ["CVE-2026-160414"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-160414",
            "https://github.com/OpenSignLabs/OpenSign",
        ],
        "tags": ["opensign", "parse", "cve-2026-160414"],
        "agent": {
            "approval_required": False,
            "reversible": True,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/opensign_cve_2026_160414_contact_takeover",
                ],
            },
        },
    }

    def run(self):
        for path in ("/locales/en/translation.json", "/"):
            r = self.http_request("GET", path, timeout=12)
            if not r or int(r.status_code or 0) != 200:
                continue
            if "OpenSign" in (r.text or ""):
                self.set_info(
                    severity="high",
                    cve="CVE-2026-160414",
                    reason=(
                        "OpenSign panel; versions <= 3.3.3 may expose contact "
                        "Parse users with email-as-password"
                    ),
                    path=path,
                )
                return True
        return False