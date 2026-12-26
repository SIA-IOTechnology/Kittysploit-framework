#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-157312 — Proxmox VE spiceterm heap overflow (SPICE console)."""

import json
import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-157312"
    _FIXED_SPICETERM = (3, 4, 3)

    @staticmethod
    def _parse_spiceterm_version(raw: str) -> Optional[Tuple[int, int, int]]:
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _spiceterm_affected(cls, version: Tuple[int, int, int]) -> bool:
        return version < cls._FIXED_SPICETERM

    __info__ = {
        "name": "Proxmox VE CVE-2026-157312 detect",
        "description": (
            "Detects Proxmox VE and flags spiceterm versions before 3.4.3. Exploitation "
            "requires VM.Console / SPICE access to send crafted VD_AGENT_MONITORS_CONFIG "
            "(host privilege escalation, not unauthenticated HTTP)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-157312",
            "https://pocindex.io/CVE-2026-157312",
        ],
        "tags": ["proxmox", "hypervisor", "spiceterm", "spice", "cve-2026-157312"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {"suggested_followups": ["scanner/http/proxmox_detect"]},
        },
    }

    port = OptPort(8006, "Proxmox VE HTTPS port", required=False)
    ssl = OptBool(True, "Use HTTPS", required=False, advanced=True)

    def _proxmox_present(self) -> bool:
        for path in ("/", "/api2/json/version"):
            resp = self.http_request("GET", path, allow_redirects=False)
            if not resp:
                continue
            body = (resp.text or "").lower()
            if "proxmox" in body or "pve" in body:
                return True
        return False

    def _spiceterm_version_hint(self) -> str:
        resp = self.http_request("GET", "/api2/json/version", allow_redirects=False)
        if not resp or int(resp.status_code or 0) not in (200, 401):
            return ""
        try:
            payload = resp.json()
        except (json.JSONDecodeError, AttributeError):
            return ""
        release = ""
        if isinstance(payload, dict):
            data = payload.get("data") or payload
            if isinstance(data, dict):
                release = str(data.get("release") or data.get("version") or "")
        if not release:
            return ""
        match = re.search(r"spiceterm[^\d]*(\d+\.\d+\.\d+)", release, re.I)
        return match.group(1) if match else ""

    def run(self):
        if not self._proxmox_present():
            return False
        spice_ver = self._spiceterm_version_hint()
        parsed = self._parse_spiceterm_version(spice_ver) if spice_ver else None
        if parsed and not self._spiceterm_affected(parsed):
            self.set_info(
                severity="info",
                cve=self.CVE_ID,
                reason=f"Proxmox detected; spiceterm {spice_ver} appears patched",
                confidence="medium",
            )
            return False
        reason = (
            f"Proxmox VE with spiceterm {spice_ver} < 3.4.3 (SPICE console heap overflow)"
            if parsed
            else "Proxmox VE detected — assume spiceterm < 3.4.3 until package version confirmed"
        )
        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason=reason,
            confidence="high" if parsed else "low",
        )
        return True