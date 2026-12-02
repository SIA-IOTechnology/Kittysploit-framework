#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Supsystic Data Tables < 1.15.8 global nonce IDOR surface (CVE-2026-110016)."""

from __future__ import annotations

import re
import secrets

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Supsystic Data Tables CVE-2026-110016 disclosure detect",
        "description": (
            "Detects CVE-2026-110016: front-end DTGS_NONCE_FRONTEND allows "
            "unauthenticated getPageRows AJAX for arbitrary table IDs."
        ),
        "author": ["KittySploit Team"],
        "severity": "medium",
        "cve": "CVE-2026-110016",
        "references": [
            "https://wpscan.com/vulnerability/3ff8c1cc-3975-4302-a69f-11a4538dd4e8/",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-110016",
        ],
        "tags": ["web", "scanner", "wordpress", "idor", "cve-2026-110016"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    def run(self):
        home = self.http_request("GET", "/", allow_redirects=False)
        if not home or int(home.status_code or 0) != 200:
            return False
        body = home.text or ""
        if "DTGS_NONCE_FRONTEND" not in body:
            return False
        m = re.search(r'DTGS_NONCE_FRONTEND = "([a-zA-Z0-9]{10})"', body)
        if not m:
            return False
        nonce = m.group(1)
        table_id = secrets.randbelow(999_999_999) + 1_000_000_000
        data = (
            "action=supsystic-tables&route%5Bmodule%5D=tables"
            f"&route%5Baction%5D=getPageRows&route%5Bnonce%5D={nonce}"
            f"&id={table_id}&start=0&length=25&header=0&footer=0"
        )
        r = self.http_request(
            "POST",
            "/wp-admin/admin-ajax.php",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data=data,
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            return False
        resp = r.text or ""
        if '"success":false' not in resp or '"message":' not in resp:
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-110016",
            reason="Supsystic getPageRows accepts global front-end nonce",
            confidence="medium",
        )
        return True