#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-156569 — Webmin PAM conversation login field injection."""

import re
import secrets
from typing import Optional, Tuple

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    CVE_ID = "CVE-2026-156569"
    _MAX_VERSION = (2, 680)

    @staticmethod
    def _parse_webmin_version(text: str) -> Optional[Tuple[int, int]]:
        match = re.search(r"webmin[^\d]{0,40}(\d+)\.(\d+)", text or "", re.I)
        if not match:
            return None
        return int(match.group(1)), int(match.group(2))

    @classmethod
    def _webmin_version_in_range(cls, version: Tuple[int, int]) -> bool:
        major, minor = version
        if major < cls._MAX_VERSION[0]:
            return True
        if major == cls._MAX_VERSION[0]:
            return minor <= cls._MAX_VERSION[1]
        return False

    @staticmethod
    def _looks_like_pam_login(body: str) -> bool:
        text = body or ""
        if "pam_login.cgi" not in text.lower():
            return False
        return bool(
            re.search(r'<form[^>]+action=[\"\']?[^\"\']*pam_login\.cgi', text, re.I)
            or 'name="answer"' in text
        )

    __info__ = {
        "name": "Webmin CVE-2026-156569 detect",
        "description": (
            "Detects Webmin <= 2.680 with pam_login.cgi PAM conversation surface "
            "and a safe answer-field probe (no credential bypass attempt)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-156569",
            "https://pocindex.io/CVE-2026-156569",
        ],
        "tags": ["webmin", "pam", "auth-bypass", "cve-2026-156569"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "exploit_paths"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/webmin_cve_2026_156569_pam_bypass",
                ],
            },
        },
    }

    port = OptPort(10000, "Webmin port", required=False)
    ssl = OptBool(True, "Use HTTPS", required=False, advanced=True)

    def _webmin_version_hint(self) -> str:
        for path in ("/session_login.cgi", "/pam_login.cgi", "/"):
            resp = self.http_request("GET", path, allow_redirects=True)
            if not resp:
                continue
            parsed = self._parse_webmin_version(resp.text or "")
            if parsed:
                return f"{parsed[0]}.{parsed[1]}"
        return ""

    def run(self):
        ver_raw = self._webmin_version_hint()
        parsed = None
        if ver_raw:
            parts = ver_raw.split(".", 1)
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                parsed = (int(parts[0]), int(parts[1]))
        if parsed and not self._webmin_version_in_range(parsed):
            return False

        self.set_cookie("testing", "1")
        pam_resp = self.http_request(
            "GET",
            "/pam_login.cgi",
            cookies={"testing": "1"},
            allow_redirects=True,
        )
        if not pam_resp or not self._looks_like_pam_login(pam_resp.text or ""):
            return False

        first = secrets.token_hex(4)
        second = secrets.token_hex(4)
        probe = self.http_request(
            method="POST",
            path="/pam_login.cgi",
            data={"answer": f"{first}+{second}"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            cookies={"testing": "1"},
            allow_redirects=False,
        )
        if not probe:
            return False
        body = (probe.text or "").lower()
        if int(probe.status_code or 0) != 200:
            return False
        if "invalid characters" in body:
            return False
        if "pam_login.cgi" not in body or 'name="answer"' not in body:
            return False

        detail = "PAM conversation login exposed"
        if ver_raw:
            detail = f"Webmin {ver_raw}: {detail}"
        self.set_info(severity="critical", cve=self.CVE_ID, reason=detail, confidence="high")
        return True