#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detect Perfex CRM and CVE-2026-132058 exposure (autologin cookie deserialization)."""

from __future__ import annotations

import collections
import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_AUTH_PATHS = (
    "/admin/authentication",
    "/index.php/admin/authentication",
)
_PATCHED_VERSION = "3.4.1"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Perfex CRM Autologin Deserialization - Detect (CVE-2026-132058)",
        "description": (
            "Fingerprints Perfex CRM via the admin login page and asset ?v= version strings. "
            "Versions below 3.4.1 are affected by unsafe autologin cookie unserialize (RCE)."
        ),
        "author": ["KittySploit Team"],
        "cve": ["CVE-2026-132058"],
        "severity": "critical",
        "tags": ["perfex", "perfex-crm", "php", "deserialization", "scanner", "cve-2026-132058"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/perfex_cve_2026_132058_rce",
                ],
            },
        },
    }

    auth_path = OptString("", "Override login probe path", required=False, advanced=True)

    def _url_prefix(self) -> str:
        return str(self.path or "/").rstrip("/")

    def _join_path(self, suffix: str) -> str:
        suffix = suffix if suffix.startswith("/") else f"/{suffix}"
        prefix = self._url_prefix()
        if prefix and prefix != "/":
            return f"{prefix}{suffix}"
        return suffix

    @classmethod
    def _parse_version(cls, body: str):
        versions = re.findall(r"[?&]v=(\d+\.\d+\.\d+)", body or "")
        if versions:
            return collections.Counter(versions).most_common(1)[0][0]
        match = re.search(r"Perfex[^0-9]{0,20}(\d+\.\d+\.\d+)", body or "", re.I)
        return match.group(1) if match else None

    def run(self):
        explicit = str(self.auth_path or "").strip()
        paths = [explicit] if explicit else list(_AUTH_PATHS)
        for rel in paths:
            if not rel.startswith("/"):
                rel = "/" + rel
            path = self._join_path(rel)
            response = self.http_request(method="GET", path=path, allow_redirects=False)
            if not response or int(response.status_code or 0) in (0, 404):
                continue
            body = response.text or ""
            if "?v=" not in body and "Login" not in body and "/assets/" not in body:
                continue
            version = self._parse_version(body)
            affected = None
            if version:
                try:
                    affected = tuple(int(x) for x in version.split(".")) < (3, 4, 1)
                except Exception:
                    affected = None
            reason = "Perfex CRM admin login detected"
            if version:
                reason += " (version %s)" % version
            if affected is True:
                reason += " — likely vulnerable (< %s)" % _PATCHED_VERSION
            elif affected is False:
                reason += " — public assets suggest >= %s (hot-patch possible)" % _PATCHED_VERSION
            self.set_info(
                severity="critical" if affected is not False else "info",
                cve="CVE-2026-132058",
                reason=reason,
                path=path,
                version=version or "unknown",
            )
            return True
        return False