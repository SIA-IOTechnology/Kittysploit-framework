#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VMware vCenter VMware Directory auth bypass — build detect (CVE-2026-59309)."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.vmware.vcenter_version import (
    parse_vcenter_version,
    soap_retrieve_service_content_body,
    vcenter_cve_2026_593x_vulnerable,
)

_HEADERS = {
    "Content-Type": "text/xml; charset=utf-8",
    "SOAPAction": '"urn:vim25/6.0"',
}


class Module(Scanner, Http_client):
    __info__ = {
        "name": "VMware vCenter CVE-2026-59309 detect",
        "description": (
            "Unauthenticated SOAP RetrieveServiceContent on /sdk/ to fingerprint "
            "vCenter builds affected by CVE-2026-59309 (auth bypass) / CVE-2026-59310."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": ["CVE-2026-59309", "CVE-2026-59310"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-59309",
            "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/security-advisories/0/38017",
        ],
        "tags": ["web", "scanner", "vmware", "vcenter", "auth-bypass", "cve-2026-59309", "vkev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "scanner/tcp/vmware_vcenter_cve_2026_123890_detect",
                ],
            },
        },
    }

    def run(self):
        resp = self.http_request(
            "POST",
            "/sdk/",
            headers=_HEADERS,
            data=soap_retrieve_service_content_body(),
            allow_redirects=True,
        )
        if not resp or int(resp.status_code or 0) != 200:
            return False
        body = resp.text or ""
        if "<apiType>VirtualCenter</apiType>" not in body:
            return False
        version, build = parse_vcenter_version(body)
        if not vcenter_cve_2026_593x_vulnerable(version or "", build):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-59309",
            reason=f"vCenter {version} build {build or '?'} in CVE-2026-59309 range",
            version=version or "",
            path="/sdk/",
            confidence="high",
        )
        return True