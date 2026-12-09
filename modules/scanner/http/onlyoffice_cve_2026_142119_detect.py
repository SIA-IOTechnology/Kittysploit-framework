#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-142119 — ONLYOFFICE (Mono) unsigned ViewState deserialization detection."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.onlyoffice import Onlyoffice


class Module(Scanner, Http_client, Onlyoffice):
    __info__ = {
        "name": "ONLYOFFICE Workspace <=12.8.0 (Mono) ViewState RCE surface",
        "description": (
            "ONLYOFFICE Community Server ≤ 12.8.0 on Mono ships ASP.NET pages with "
            "enableViewStateMac=false and no machineKey. Posts a valid benign ViewState "
            "(HTTP 200, page renders) and a corrupt ViewState (deserialization error); "
            "differing responses indicate MAC is not enforced (CVE-2026-142119). "
            "Patched 12.9.0+ rejects both identically. No code is executed on the target."
        ),
        "author": ["himfatihoner", "KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-142119",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-142119",
            "https://www.cve.org/CVERecord?id=CVE-2026-142119",
            "https://www.onlyoffice.com/blog/2026/11/onlyoffice-workspace-12-9",
            "https://github.com/himfatihoner/CVE-2026-142119",
        ],
        "tags": [
            "web",
            "scanner",
            "onlyoffice",
            "viewstate",
            "deserialization",
            "rce",
            "mono",
            "unauth",
            "cve-2026-142119",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 5,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "cve_indicator"],
            "cost": 1.0,
            "noise": 0.45,
            "value": 1.5,
            "requires": {"tech_hints_any": ["onlyoffice"]},
            "chain": {
                "produces_capabilities": [{"capability": "cve_indicator", "from_detail": ""}],
                "suggested_followups": [
                    "exploits/linux/http/onlyoffice_cve_2026_142119_rce",
                    "scanner/http/onlyoffice_detect",
                ],
            },
        },
    }

    target_path = OptString("", "Force .aspx path (e.g. /Auth.aspx)", required=False)
    target_url = OptString("", "Full URL hint for endpoint resolution", required=False)

    def run(self):
        hint = str(self.target_url or self.path or "").strip()
        forced = str(self.target_path or "").strip()
        vuln, path, detail = self.probe_onlyoffice_viewstate_mac(
            forced_path=forced,
            target_hint=hint,
        )
        b_code = detail.get("benign_code", 0)
        c_code = detail.get("corrupt_code", 0)
        if not b_code and not c_code:
            return False
        if vuln:
            self.set_info(
                severity="critical",
                cve="CVE-2026-142119",
                reason=(
                    "ViewState deserialized without MAC (benign vs corrupt response differ); "
                    "ONLYOFFICE Mono builds ≤12.8.0"
                ),
                path=path,
                benign_http=b_code,
                corrupt_http=c_code,
                confidence="high",
            )
            return True
        return False