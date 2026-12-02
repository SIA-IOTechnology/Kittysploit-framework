#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-25242 — Gogs unauthenticated /releases/attachments probe."""

from __future__ import annotations

import re
import secrets

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Auxiliary, Http_client):
    __info__ = {
        "name": "Gogs CVE-2026-25242 attachment upload probe",
        "description": (
            "POST /releases/attachments without auth; vulnerable builds return "
            "500 Internal Server Error containing Gogs (upload handler reached)."
        ),
        "author": ["KittySploit Team"],
        "cve": ["CVE-2026-25242"],
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-25242"],
        "tags": ["gogs", "upload", "cve-2026-25242", "auxiliary"],
        "agent": {
            "approval_required": True,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": ["scanner/http/gogs_cve_2026_25242_detect"],
            },
        },
    }

    def _csrf(self) -> str | None:
        r = self.http_request("GET", "/", allow_redirects=False)
        if not r:
            return None
        m = re.search(r"_csrf=([^;]+);", str(r.headers), re.I)
        return m.group(1) if m else None

    def run(self):
        csrf = self._csrf()
        if not csrf:
            print_error("CSRF cookie missing")
            return False
        boundary = f"kitty{secrets.token_hex(4)}"
        field = "file"
        value = "kitty-probe"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field}"\r\n\r\n'
            f"{value}\r\n"
            f"--{boundary}--\r\n"
        )
        r = self.http_request(
            "POST",
            "/releases/attachments",
            headers={
                "X-Csrf-Token": csrf,
                "Cookie": f"_csrf={csrf}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
            data=body,
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 500:
            print_error("Expected 500 from attachment handler")
            return False
        text = r.text or ""
        if "Internal Server Error" not in text or "Gogs" not in text:
            print_error("Gogs error page not matched")
            return False
        print_success("Gogs attachment endpoint accepts unauthenticated POST")
        self.set_info(severity="critical", cve="CVE-2026-25242")
        return True