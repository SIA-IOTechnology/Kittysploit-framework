#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Vite dev server fs bypass via vite-wasm-instance (CVE-2026-112947)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Vite CVE-2026-112947 dev server path traversal detect",
        "description": (
            "Detects CVE-2026-112947: exposed Vite dev client (/@vite/client). "
            "File read proof is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-112947",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-112947"],
        "tags": ["web", "scanner", "vite", "lfi", "cve-2026-112947", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/vite_cve_2026_112947_fs_read",
                ],
            },
        },
    }

    def run(self):
        home = self.http_request("GET", "/", allow_redirects=False)
        if not home or int(home.status_code or 0) != 200:
            return False
        if "/@vite/client" not in (home.text or ""):
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-112947",
            reason="Vite dev server exposed (use auxiliary for /@fs read proof)",
            confidence="medium",
        )
        return True