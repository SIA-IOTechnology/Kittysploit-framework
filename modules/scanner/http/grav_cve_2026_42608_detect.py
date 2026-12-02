#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Grav FormFlash path traversal surface (CVE-2026-42608)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_CONTACT_PATHS = ("", "contact", "contact-us", "contacts", "en/contact")


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Grav CVE-2026-42608 surface",
        "description": (
            "Finds Grav POST form with form-nonce. "
            "FormFlash traversal write is in the exploit module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-42608",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-42608"],
        "tags": ["web", "scanner", "grav", "traversal", "cve-2026-42608", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 6,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/grav_cve_2026_42608_formflash_write",
                ],
            },
        },
    }

    def _find_form(self, html: str):
        if not html:
            return None
        nonce_m = re.search(r'name="form-nonce"[^>]*value="([a-f0-9]{32})"', html)
        name_m = re.search(r'name="__form-name__"[^>]*value="([^"]+)"', html)
        action_m = re.search(
            r'action="(/[^"]*)"[^>]*method="(?i:post)"', html, re.I
        )
        if nonce_m and name_m and action_m:
            return {
                "nonce": nonce_m.group(1),
                "formname": name_m.group(1),
                "action": action_m.group(1),
            }
        return None

    def run(self):
        for sub in _CONTACT_PATHS:
            path = f"/{sub}" if sub else "/"
            r = self.http_request("GET", path, allow_redirects=True)
            if not r or int(r.status_code or 0) != 200:
                continue
            form = self._find_form(r.text or "")
            if not form:
                continue
            self.set_info(
                severity="high",
                cve="CVE-2026-42608",
                reason="Grav POST form with FormFlash nonce",
                path=path,
                confidence="medium",
            )
            return True
        home = self.http_request("GET", "/", allow_redirects=False)
        if home and "grav" in (home.text or "").lower():
                self.set_info(
                    severity="medium",
                    cve="CVE-2026-42608",
                    reason="Grav CMS without exploitable contact form",
                    confidence="low",
                )
                return True
        return False