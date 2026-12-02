#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detect CVE-2026-123214 — leftover Joomla web installer remove view on installed sites."""

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.joomla_probe import Joomla


class Module(Scanner, Http_client, Joomla):

    __info__ = {
        "name": "Joomla CVE-2026-123214 installer auth bypass surface",
        "description": (
            "Detects Joomla installations where installation/index.php remains reachable "
            "after configuration.php exists (installer remove view). This is the "
            "misconfiguration exploited by CVE-2026-123214."
        ),
        "author": [
            "Dhairya Shukla",
            "Cấn Quang Hiếu",
            "Vedant Shinde",
            "Adham Mohammed Abd Al-Kawi",
            "Tilaksingh Rana",
            "KittySploit Team",
        ],
        "severity": "critical",
        "cve": "CVE-2026-123214",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-123214"],
        "modules": ["exploits/multi/http/joomla_cve_2026_123214_rce"],
        "tags": [
            "web",
            "scanner",
            "joomla",
            "installer",
            "misconfig",
            "cve-2026-123214",
            "rce",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 5,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "cost": 1.0,
            "noise": 0.3,
            "value": 1.0,
            "requires": {
                "min_endpoints": 0,
                "min_params": 0,
                "tech_hints_any": ["joomla", "php"],
                "tech_hints_all": [],
                "specializations_any": [],
                "risk_signals_any": [],
                "auth_session": False,
                "capabilities_any": [],
                "capabilities_all": [],
                "confidence_min": {},
                "confidence_min_any": {"joomla": 0.3, "php": 0.3},
                "endpoint_pattern_any": [],
                "param_any": [],
                "api_surface_ready": False,
            },
            "chain": {
                "produces_capabilities": [
                    {"capability": "rce", "from_detail": "installer_remove_view"},
                    {"capability": "admin_surface", "from_detail": ""},
                ],
                "consumes_capabilities": [],
                "option_bindings": {},
                "suggested_followups": [
                    "exploits/multi/http/joomla_cve_2026_123214_rce",
                ],
            },
        },
    }

    _AFFECTED_RANGES = (((4, 0, 0), (5, 4, 10)), ((6, 0, 0), (6, 2, 0)))

    admin_path = OptString(
        "/administrator",
        "Joomla administrator path",
        required=False,
        advanced=True,
    )

    @classmethod
    def _semver_triple(cls, value: str):
        match = re.match(r"(\d+)\.(\d+)\.(\d+)", value or "")
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _version_state(cls, version: str | None) -> str:
        if not version:
            return "unknown"
        parsed = cls._semver_triple(version)
        if parsed is None:
            return "unknown"
        for low, high in cls._AFFECTED_RANGES:
            if low <= parsed <= high:
                return "affected"
        return "fixed/not affected"

    def run(self):
        admin_path = self.normalize_admin_path(str(self.admin_path or "/administrator"))
        info = self.probe_web_installer(admin_path)
        if not info.get("remove_view"):
            return False

        joomla = self.probe_joomla()
        version = info.get("version") or joomla.get("version")
        vstate = self._version_state(version)
        exploitable = vstate != "fixed/not affected"
        severity = "critical" if exploitable else "medium"
        reason = (
            "Leftover Joomla web installer renders remove view on an installed site "
            f"(version {version or 'unknown'}, {vstate})"
        )
        self.set_info(
            severity=severity,
            reason=reason,
            path="/installation/index.php",
            cve="CVE-2026-123214",
            version=version,
            version_state=vstate,
            vulnerable=exploitable,
        )
        return True