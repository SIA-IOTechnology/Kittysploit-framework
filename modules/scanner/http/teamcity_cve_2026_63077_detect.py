#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-63077 — JetBrains TeamCity unauthenticated agent polling RCE."""

import re
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.http.response_validation import parse_json_response


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-63077"

    @staticmethod
    def _parse_teamcity_version(raw: str) -> Optional[Tuple[int, int, int]]:
        text = (raw or "").strip()
        match = re.search(r"(\d{4})\.(\d+)\.(\d+)", text)
        if match:
            return int(match.group(1)), int(match.group(2)), int(match.group(3))
        match = re.search(r"(\d{4})\.(\d+)", text)
        if match:
            return int(match.group(1)), int(match.group(2)), 0
        return None

    @classmethod
    def _teamcity_version_affected(cls, version: Tuple[int, int, int]) -> bool:
        year, stream, patch = version
        if year == 2026 and stream == 1:
            return patch < 3
        if year == 2025 and stream == 11:
            return patch < 7
        return False

    __info__ = {
        "name": "JetBrains TeamCity CVE-2026-63077 detect",
        "description": (
            "Detects TeamCity builds before 2026.1.3 / 2025.11.7 and probes unauthenticated "
            "synthetic agent registration on /app/agents/v1/register (agent polling RCE chain)."
        ),
        "author": ["KittySploit Team", "Rapid7 Labs"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-63077",
            "https://pocindex.io/CVE-2026-63077",
        ],
        "tags": ["teamcity", "jetbrains", "deserialization", "unauth", "cve-2026-63077"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "exploit_paths"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/teamcity_cve_2026_63077_rce",
                    "scanner/http/teamcity_detect",
                ],
            },
        },
    }

    port = OptPort(8111, "TeamCity HTTP port", required=False)
    ssl = OptBool(False, "Use HTTPS", required=False, advanced=True)
    probe_register = OptBool(
        True,
        "POST minimal agent registration XML (safe probe)",
        required=False,
        advanced=True,
    )

    def _server_version(self) -> str:
        for path in ("/app/rest/server", "/"):
            resp = self.http_request("GET", path, allow_redirects=False)
            if not resp:
                continue
            headers = {k.lower(): v for k, v in resp.headers.items()}
            ver = headers.get("teamcity-version") or ""
            if ver:
                return ver
            if path.endswith("/server"):
                data, err = parse_json_response(resp)
                if not err and data:
                    return str(data.get("version") or data.get("versionMajor") or "")
        return ""

    def _probe_agent_register(self) -> bool:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<register>"
            "<agentName>kittysploit-probe</agentName>"
            "<authorizationToken></authorizationToken>"
            "<protocolVersion>1</protocolVersion>"
            "</register>"
        )
        resp = self.http_request(
            method="POST",
            path="/app/agents/v1/register",
            data=xml.encode("utf-8"),
            headers={"Content-Type": "application/xml"},
            allow_redirects=False,
        )
        if not resp:
            return False
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return int(resp.status_code or 0) == 200 and bool(headers.get("teamcity-agentsessionid"))

    def run(self):
        ver_raw = self._server_version()
        parsed = self._parse_teamcity_version(ver_raw) if ver_raw else None
        if parsed and not self._teamcity_version_affected(parsed):
            return False

        register_open = bool(self.probe_register and self._probe_agent_register())
        if not register_open and not parsed:
            return False

        detail_parts = []
        if ver_raw:
            detail_parts.append(f"TeamCity {ver_raw}")
        if register_open:
            detail_parts.append("unauthenticated agent registration accepted")
        elif parsed:
            detail_parts.append("version in affected range (registration not confirmed)")

        self.set_info(
            severity="critical",
            cve=self.CVE_ID,
            reason=" — ".join(detail_parts) or self.CVE_ID,
            confidence="high" if register_open else "medium",
        )
        return True