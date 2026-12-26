#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-93603 — vm2 < 3.12.1 sandbox escape via sloppy host functions."""

import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-93603"
    _FIXED = (3, 12, 1)
    _RUNNER_PATHS = ("/run", "/api/run", "/eval", "/api/eval", "/sandbox", "/api/sandbox")

    @staticmethod
    def _parse_semver3(raw: str) -> Optional[Tuple[int, int, int]]:
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _vm2_version_affected(cls, version: Tuple[int, int, int]) -> bool:
        return version < cls._FIXED

    @staticmethod
    def _body_hints_vm2(body: str) -> bool:
        low = (body or "").lower()
        return "vm2" in low or '"vm2"' in low or "nodevm" in low

    __info__ = {
        "name": "vm2 CVE-2026-93603 detect",
        "description": (
            "Heuristic for Node services running vm2 through 3.12.0 where non-strict host "
            "functions are passed into the sandbox (GHSA-j89j-5m6r-cr2q sandbox escape)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-93603",
            "https://pocindex.io/CVE-2026-93603",
        ],
        "tags": ["vm2", "node", "sandbox", "cve-2026-93603"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "approval_required": False,
            "produces": ["tech_hints", "endpoints", "risk_signals"],
            "chain": {
                "suggested_followups": ["exploits/multi/http/vm2_cve_2026_93603_rce"],
            },
        },
    }

    runner_path = OptString("", "Pinned code-runner path (empty = probe defaults)", False)

    def _vm2_version_from_body(self, body: str) -> str:
        for pattern in (
            r'"vm2"\s*:\s*"([^"]+)"',
            r"vm2[@\s]+v?(\d+\.\d+\.\d+)",
            r"vm2[/-](\d+\.\d+\.\d+)",
        ):
            match = re.search(pattern, body or "", re.I)
            if match:
                return match.group(1)
        return ""

    def run(self):
        root = self.http_request("GET", "/", allow_redirects=True)
        body = (root.text or "") if root else ""
        hints = self._body_hints_vm2(body)
        ver_raw = self._vm2_version_from_body(body)
        parsed = self._parse_semver3(ver_raw) if ver_raw else None
        if parsed and not self._vm2_version_affected(parsed):
            return False

        path = (self.runner_path or "").strip()
        endpoint_hit = False
        paths = [path] if path else list(self._RUNNER_PATHS)
        for candidate in paths:
            p = candidate if candidate.startswith("/") else f"/{candidate}"
            probe = self.http_request("POST", p, data=b"{}", headers={"Content-Type": "application/json"})
            if probe and int(probe.status_code or 0) in (400, 405, 415, 422, 500):
                endpoint_hit = True
                break
            if probe and int(probe.status_code or 0) == 200:
                endpoint_hit = True
                break

        if not hints and not endpoint_hit and not parsed:
            return False

        detail = "vm2 code-runner surface"
        if ver_raw:
            detail = f"vm2 {ver_raw} — {detail}"
        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason=detail,
            confidence="medium" if hints or parsed else "low",
        )
        return True