#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-155970 — MitraStar GPT-2741GNAC mhs_diagnose.cgi injection surface."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.mitrastar import DIAGNOSE_PATH, Mitrastar


class Module(Scanner, Http_client, Mitrastar):
    __info__ = {
        "name": "MitraStar GPT-2741GNAC CVE-2026-155970 Detect",
        "description": (
            "Fingerprints MitraStar GPT-2741GNAC / Movistar HGU and checks for "
            "/cgi-bin/mhs_diagnose.cgi. Active confirmation requires "
            "session_key or password (exploit module)."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": ["CVE-2026-155970"],
        "references": [
            "https://gist.github.com/miguelgonpam/fd5be606c1acaf1b1ddf750053d8be4c",
        ],
        "tags": [
            "web",
            "scanner",
            "mitrastar",
            "gpt-2741gnac",
            "router",
            "cve-2026-155970",
        ],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "produces": ["tech_hints", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "exploits/linux/router/mitrastar_gpt_2741_cve_2026_155970_rce",
                ],
            },
        },
    }

    port = OptPort(80, "HTTP port")
    ssl = OptBool(False, "Use HTTPS", required=False)

    def run(self):
        fp_ok, fp_reason = self.mitrastar_fingerprint()
        if not fp_ok:
            return False

        resp = self.http_request("GET", DIAGNOSE_PATH, allow_redirects=False)
        code = int(resp.status_code or 0) if resp else 0
        endpoint_hit = resp is not None and code in (200, 302, 401, 403)

        if not endpoint_hit:
            self.set_info(
                severity="medium",
                cve="CVE-2026-155970",
                reason=f"{fp_reason}; mhs_diagnose.cgi not reachable",
                confidence="low",
            )
            return True

        self.set_info(
            severity="high",
            cve="CVE-2026-155970",
            reason=f"{fp_reason}; {DIAGNOSE_PATH} reachable (HTTP {code})",
            endpoint=DIAGNOSE_PATH,
            confidence="medium",
        )
        return True