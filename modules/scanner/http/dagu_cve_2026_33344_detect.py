#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dagu encoded-slash path traversal surface (CVE-2026-33344)."""

from __future__ import annotations

import secrets
import string

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Dagu CVE-2026-33344 surface",
        "description": (
            "Detects Dagu /api/v1/dags/{name}/spec API. "
            "Arbitrary YAML read is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-33344",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-33344",
            "https://github.com/dagu-org/dagu/security/advisories/GHSA-ph8x-4jfv-v9v8",
        ],
        "tags": ["web", "scanner", "dagu", "lfi", "cve-2026-33344"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/dagu_cve_2026_33344_yaml_read",
                ],
            },
        },
    }

    def run(self):
        probe = "".join(
            secrets.choice(string.ascii_lowercase) for _ in range(12)
        )
        r = self.http_request(
            "GET",
            f"/api/v1/dags/{probe}/spec",
            allow_redirects=False,
        )
        if not r:
            return False
        body = r.text or ""
        if int(r.status_code or 0) == 404 and "not_found" in body and "DAG not found" in body:
            self.set_info(
                severity="high",
                cve="CVE-2026-33344",
                reason="Dagu DAG spec API exposed",
                confidence="medium",
            )
            return True
        if "dagu" in body.lower() or int(r.status_code or 0) in (401, 403):
            self.set_info(
                severity="high",
                cve="CVE-2026-33344",
                reason="Dagu API responded",
                confidence="low",
            )
            return True
        ui = self.http_request("GET", "/", allow_redirects=False)
        if ui and "dagu" in (ui.text or "").lower():
            self.set_info(
                severity="high",
                cve="CVE-2026-33344",
                reason="Dagu UI title detected",
                confidence="low",
            )
            return True
        return False