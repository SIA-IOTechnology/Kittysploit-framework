#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-39987 — Marimo unauthenticated /terminal/ws PTY detection."""

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.marimo import Marimo

_VULN_ID = re.compile(r"uid=\d+")


class Module(Scanner, Http_client, Marimo):
    __info__ = {
        "name": "Marimo pre-auth terminal WebSocket RCE detection",
        "description": (
            "Detects CVE-2026-39987 by executing a probe command through Marimo "
            "/terminal/ws without authentication."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "modules": ["exploits/multi/http/marimo_cve_2026_39987_rce"],
        "references": [
            "https://github.com/advisories/GHSA-2679-6mx9-h9xc",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-39987",
            "https://github.com/marimo-team/marimo",
        ],
        "cve": "CVE-2026-39987",
        "tags": ["web", "scanner", "marimo", "websocket", "rce", "cve-2026-39987"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/marimo_cve_2026_39987_rce",
                ],
            },
        },
    }

    port = OptPort(Marimo.DEFAULT_PORT, "Marimo listen port", required=True)
    ssl = OptBool(False, "Use WSS when the target speaks TLS", required=False)
    path = OptString(Marimo.TERMINAL_WS, "Terminal WebSocket path", required=False)
    base_path = OptString("/", "HTTP base path for fingerprint", required=False)

    def run(self):
        version = self.marimo_http_version()
        if version and not self.version_lt(version, self.PATCHED_VERSION):
            return False

        if not self.marimo_detected():
            return False

        try:
            ok, output = self.marimo_probe("id")
        except Exception:
            return False

        if not ok and not _VULN_ID.search(output or ""):
            return False

        evidence = ""
        for line in (output or "").splitlines():
            if _VULN_ID.search(line):
                evidence = line.strip()[:240]
                break

        self.set_info(
            severity="critical",
            cve="CVE-2026-39987",
            reason="Unauthenticated /terminal/ws executes shell commands",
            endpoint=self.marimo_ws_path(),
            version=version or "unknown",
            evidence=evidence or "id probe succeeded",
            service="marimo",
        )
        return True