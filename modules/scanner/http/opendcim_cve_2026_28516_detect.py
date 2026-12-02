#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""openDCIM install.php SQLi/RCE surface (CVE-2026-28516)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "openDCIM CVE-2026-28516 surface",
        "description": (
            "Detects openDCIM install.php (unauth SQLi/RCE — use dedicated exploit, "
            "not bundled in scanner)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-28516",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-28516"],
        "tags": ["web", "scanner", "opendcim", "cve-2026-28516"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/opendcim_cve_2026_28517_sqli_probe",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", "/install.php", allow_redirects=False)
        if not r or int(r.status_code or 0) not in (200, 302):
            return False
        if "opendcim" not in (r.text or "").lower() and "fac_" not in (r.text or ""):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-28516",
            reason="openDCIM install.php reachable",
            confidence="medium",
        )
        return True