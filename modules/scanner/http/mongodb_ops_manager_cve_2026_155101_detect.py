#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-155101 — MongoDB Ops Manager password-reset Unicode twin takeover."""

import json
import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-155101"
    _PATCHED_8 = (8, 0, 29)
    _PATCHED_9 = (9, 0, 3)

    @staticmethod
    def _parse_semver3(raw: str) -> Optional[Tuple[int, int, int]]:
        match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
        if not match:
            return None
        return int(match.group(1)), int(match.group(2)), int(match.group(3))

    @classmethod
    def _ops_manager_version_affected(cls, version: Tuple[int, int, int]) -> bool:
        major, minor, patch = version
        if major < 8:
            return True
        if major == 8 and (minor, patch) < (0, 29):
            return True
        if major == 9 and (minor, patch) < (0, 3):
            return True
        return False

    __info__ = {
        "name": "MongoDB Ops Manager CVE-2026-155101 detect",
        "description": (
            "Detects MongoDB Ops Manager before 8.0.29 / 9.0.3 and whether open "
            "self-registration is enabled (default). Full takeover uses Unicode "
            "case-fold twin reset tokens against usernames containing i or s."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-155101",
            "https://pocindex.io/CVE-2026-155101",
        ],
        "tags": ["mongodb", "ops-manager", "auth-bypass", "cve-2026-155101"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "exploit_paths"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/mongodb_ops_manager_cve_2026_155101_reset_takeover",
                    "scanner/http/mongodb_ops_manager_detect",
                ],
            },
        },
    }

    probe_registration = OptBool(
        True,
        "POST /user/registerCall probe for REGISTRATION_DISABLED",
        required=False,
        advanced=True,
    )

    def _ops_manager_version(self) -> str:
        for path in ("/v2/application", "/v2/application/automationConfig"):
            resp = self.http_request("GET", path, allow_redirects=False)
            if not resp or not resp.text:
                continue
            match = re.search(r'"applicationVersion"\s*:\s*"([^"]+)"', resp.text)
            if match:
                return match.group(1)
            try:
                data = resp.json()
            except (json.JSONDecodeError, AttributeError):
                continue
            if isinstance(data, dict):
                ver = data.get("applicationVersion") or data.get("version")
                if ver:
                    return str(ver)
        return ""

    def _registration_open(self) -> Optional[bool]:
        probe_user = f"kitty-probe-{self.random_text(6)}"
        resp = self.http_request(
            method="POST",
            path="/user/registerCall",
            data=json.dumps(
                {
                    "username": probe_user,
                    "password": "Probe!12345",
                    "firstName": "Kitty",
                    "lastName": "Probe",
                    "newGroup": False,
                }
            ),
            headers={"Content-Type": "application/json"},
            allow_redirects=False,
        )
        if not resp:
            return None
        try:
            body = resp.json()
        except (json.JSONDecodeError, AttributeError):
            return None
        if body.get("errorCode") == "REGISTRATION_DISABLED":
            return False
        if resp.status_code == 200 and body.get("csrfToken"):
            return True
        return None

    def run(self):
        login = self.http_request("GET", "/account/login", allow_redirects=False)
        body = (login.text or "") if login else ""
        if "MongoDB Ops Manager" not in body:
            return False

        version = self._ops_manager_version()
        parsed = self._parse_semver3(version) if version else None
        if parsed and not self._ops_manager_version_affected(parsed):
            return False

        reg_open = self._registration_open() if self.probe_registration else None
        if reg_open is False:
            self.set_info(
                severity="info",
                cve=self.CVE_ID,
                reason=f"Ops Manager {version or '?'} — self-registration disabled",
                confidence="medium",
            )
            return False

        parts = [f"Ops Manager {version or 'detected'}"]
        if reg_open:
            parts.append("self-registration enabled")
        parts.append("password-reset Unicode twin exposure (pre-8.0.29 / 9.0.3)")
        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason="; ".join(parts),
            confidence="high" if reg_open else "medium",
        )
        return True