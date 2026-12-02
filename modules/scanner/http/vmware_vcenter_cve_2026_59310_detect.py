#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VMware vCenter syslog RCE — same build matrix as CVE-2026-59309 (CVE-2026-59310)."""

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
        "name": "VMware vCenter CVE-2026-59310 detect",
        "description": (
            "Same unauthenticated vCenter SOAP version check as CVE-2026-59309; "
            "flags builds also vulnerable to CVE-2026-59310 (syslog traversal RCE)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": ["CVE-2026-59310"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-59310",
            "https://github.com/atredispartners/advisories/blob/master/2026/ATREDIS-2026-0008.md",
        ],
        "tags": ["web", "scanner", "vmware", "vcenter", "rce", "cve-2026-59310", "vkev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": [
                    "scanner/http/vmware_vcenter_cve_2026_59309_detect",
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
            cve="CVE-2026-59310",
            reason=f"vCenter {version} build {build or '?'} in CVE-2026-59310 range",
            version=version or "",
            path="/sdk/",
            confidence="high",
        )
        return True