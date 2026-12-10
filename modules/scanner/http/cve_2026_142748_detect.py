#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-142748 (NemesIIS) — IIS + ASP.NET Framework unauth compile-time RCE detection."""

from __future__ import annotations

from kittysploit import *
from lib.exploit.nemesiis_cve_2026_142748 import Nemesiis_iis
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client, Nemesiis_iis):
    __info__ = {
        "name": "IIS NemesIIS CVE-2026-142748 ASP.NET RCE detection",
        "description": (
            "CVE-2026-142748 (NemesIIS): unauthenticated remote code execution in IIS with "
            "ASP.NET Framework 4.6.2–4.8.1 via crafted URL path smuggling into WinSxS "
            "compressed .aspx pages compiled as VB.NET. This module sends marker-only GET "
            "requests (body marker NEMESIIS-RCE:<hostname> and/or X-NemesIIS response header); "
            "no arbitrary command execution. Patched in the December 2026 cumulative updates."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-142748",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-142748",
            "https://www.cve.org/CVERecord?id=CVE-2026-142748",
        ],
        "modules": [
            "auxiliary/admin/http/cve_2026_142748_probe",
            "exploits/windows/http/cve_2026_142748_rce",
        ],
        "tags": [
            "web",
            "scanner",
            "iis",
            "microsoft",
            "aspnet",
            "vbnet",
            "rce",
            "unauth",
            "nemesiis",
            "cve-2026-142748",
            "kev",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 12,
            "reversible": True,
            "approval_required": True,
            "produces": ["tech_hints", "risk_signals", "cve_indicator"],
            "cost": 2.0,
            "noise": 0.55,
            "value": 2.0,
            "requires": {
                "tech_hints_any": ["iis", "microsoft-iis", "asp.net", "aspnet"],
            },
            "chain": {
                "suggested_followups": [
                    "exploits/windows/http/cve_2026_142748_rce",
                    "auxiliary/admin/http/cve_2026_142748_probe",
                    "scanner/http/microsoft_iis_version_detect",
                    "scanner/http/server_banner_detect",
                ],
            },
        },
    }

    skip_surface_check = OptBool(
        False,
        "Run NemesIIS probe even when IIS/ASP.NET banners were not seen first",
        required=False,
        advanced=True,
    )

    def nemesiis_looks_like_iis(self) -> bool:
        response = self.http_request(method="GET", path="/", allow_redirects=False, timeout=8)
        if not response:
            return False
        server = str(response.headers.get("Server", "")).lower()
        powered = str(response.headers.get("X-Powered-By", "")).lower()
        asp = str(response.headers.get("X-AspNet-Version", "")).lower()
        if "microsoft-iis" in server or "asp.net" in powered or asp:
            return True
        body = (response.text or "").lower()
        return "aspnet" in body or "iis" in body

    def run(self):
        host = self.nemesiis_resolve_host()
        if not host:
            print_error("No target host configured")
            return False

        if not self.skip_surface_check and not self.nemesiis_looks_like_iis():
            print_info("IIS / ASP.NET surface not detected on / — skipping intrusive NemesIIS probe")
            return False

        target_url = self.nemesiis_target_url()
        print_status(f"CVE-2026-142748 NemesIIS probe → {target_url}")

        outcome = self.nemesiis_probe(target_url)

        if outcome.vulnerable:
            if outcome.hostname:
                print_success(f"VULNERABLE — marker NEMESIIS-RCE:{outcome.hostname}")
            elif outcome.header_hit:
                print_success(f"VULNERABLE — header X-NemesIIS:{outcome.nonce}")
            self.set_info(
                severity="critical",
                cve="CVE-2026-142748",
                reason="NemesIIS compile-time VB.NET marker confirmed",
                hostname=outcome.hostname or "",
                header_nonce=outcome.nonce if outcome.header_hit else "",
                winsxs=outcome.winsxs or "",
                page=outcome.page or "",
                attempts=outcome.attempts,
                confidence="high",
            )
            return True

        if outcome.stopped_reason:
            print_info(f"Probe stopped: {outcome.stopped_reason}")
        if outcome.runtime_description:
            print_info(outcome.runtime_description)
        for note in outcome.notes:
            print_info(note)
        if outcome.runtime_version:
            self.set_info(
                severity="info",
                cve="CVE-2026-142748",
                reason=outcome.runtime_description or "Not vulnerable",
                aspnet_version=outcome.runtime_version,
                attempts=outcome.attempts,
                stopped=outcome.stopped_reason or "",
                confidence="medium",
            )
        return False