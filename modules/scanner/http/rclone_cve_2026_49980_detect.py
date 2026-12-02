#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Rclone RC --rc-serve unauthenticated arbitrary file read (CVE-2026-49980)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.rclone.rc_serve import fetch_rc_version, version_in_range


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Rclone CVE-2026-49980 RC serve detect",
        "description": (
            "Detects CVE-2026-49980: exposed rclone RC API in versions "
            "1.46.0–1.74.2 (file read via auxiliary module)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-49980",
        "references": [
            "https://github.com/rclone/rclone/security/advisories/GHSA-qw24-gh76-8rvv",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-49980",
        ],
        "tags": ["web", "scanner", "rclone", "lfi", "cve-2026-49980", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "exploit_paths"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/rclone_cve_2026_49980_rc_serve_read",
                ],
            },
        },
    }

    def run(self):
        ver = fetch_rc_version(self.http_request)
        if not ver or not version_in_range(ver):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-49980",
            reason=f"Rclone {ver} RC exposed in vulnerable range (confirm read with auxiliary)",
            version=ver,
            confidence="medium",
        )
        return True