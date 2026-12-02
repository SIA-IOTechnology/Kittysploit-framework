#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""n8n Form node expression injection — version gate (CVE-2026-27493)."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client


def _version_tuple(value: str):
    parts = []
    for part in str(value or "").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _vulnerable(version: str) -> bool:
    major, minor, patch = _version_tuple(version)
    if major < 1:
        return False
    if major == 1:
        return minor < 123 or (minor == 123 and patch < 22)
    if major == 2:
        return minor < 9 or (minor == 9 and patch < 3) or (minor == 10 and patch < 1)
    return False


class Module(Scanner, Http_client):
    __info__ = {
        "name": "n8n CVE-2026-27493 Form node expression injection detect",
        "description": (
            "Flags n8n < 1.123.22 (and affected 2.x) where published Form workflows may "
            "re-evaluate submitted field values (second-order expression injection)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-27493",
        "references": [
            "https://github.com/n8n-io/n8n/security/advisories/GHSA-75g8-rv7v-32f7",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-27493",
        ],
        "tags": ["web", "scanner", "n8n", "injection", "cve-2026-27493"],
        "modules": ["exploits/linux/http/n8n_full_chain_rce"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": ["scanner/http/n8n_cve_2026_21858_2025_68613"],
            },
        },
    }

    port = OptPort(5678, "n8n default port", True)

    def run(self):
        ver_resp = self.http_request("GET", "/rest/settings", allow_redirects=False)
        version = ""
        if ver_resp and int(ver_resp.status_code or 0) == 200:
            body = ver_resp.text or ""
            for needle in ('"versionCli":', '"version":'):
                if needle in body:
                    try:
                        import json

                        data = json.loads(body)
                        version = (
                            str(data.get("versionCli") or data.get("version") or "").strip()
                        )
                    except json.JSONDecodeError:
                        pass
                    break
        if not version:
            health = self.http_request("GET", "/healthz", allow_redirects=False)
            if health and (health.text or "").strip():
                version = (health.text or "").strip()
        if not version or not _vulnerable(version):
            return False
        ui = self.http_request("GET", "/", allow_redirects=True)
        if not ui or "n8n" not in (ui.text or "").lower():
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-27493",
            reason=f"n8n {version} in CVE-2026-27493 range (probe published /form/* for exploitation)",
            version=version,
            confidence="medium",
        )
        return True