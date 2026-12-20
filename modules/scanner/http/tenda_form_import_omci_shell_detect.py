#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tenda Boa formImportOMCIShell upload/RCE surface (V12 V56.1.1.11 family)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.tenda_boa import HANDLER_OMCI_PATHS, Tenda_boa


class Module(Scanner, Http_client, Tenda_boa):
    __info__ = {
        "name": "Tenda formImportOMCIShell OMCI Import Detect",
        "description": (
            "Detects Tenda / Boa devices exposing formImportOMCIShell "
            "(CVE-2021-44132 class; Tenda V12 V56.1.1.11 candidate CVE). "
            "Fingerprint only — exploitation requires admin session."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "references": [
            "https://github.com/vuln-1/vuln/blob/main/Tenda/V12_V56.1.1.11/report-1.md",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-44132",
        ],
        "tags": [
            "web",
            "scanner",
            "tenda",
            "boa",
            "boaform",
            "omci",
            "router",
            "upload",
            "rce-surface",
        ],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "endpoints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/linux/router/tenda_v12_form_import_omci_shell_rce",
                    "scanner/http/tenda_web_master_detect",
                ],
            },
        },
    }

    port = OptPort(80, "HTTP port")
    ssl = OptBool(False, "Use HTTPS", required=False)

    def run(self):
        markers = (
            "formimportomcishell",
            "formimportomci",
            "/tmp/omcishell",
            "v56.1.1.11",
            "tenda",
        )
        found_path = ""

        for path in ("/", "/login.asp", "/admin/login.asp"):
            resp = self.http_request(method="GET", path=path, allow_redirects=True)
            if not resp:
                continue
            body = (resp.text or "").lower()
            if "formimportomcishell" in body:
                found_path = path
                break
            if any(m in body for m in markers[:3]) and "tenda" in body:
                found_path = path
                break

        for handler in HANDLER_OMCI_PATHS:
            probe = self.http_request(
                method="POST",
                path=handler,
                files={"file": (None, "")},
                headers={"Accept": "*/*"},
                session=False,
                timeout=15,
            )
            if not probe:
                continue
            text = (probe.text or "").lower()
            code = int(probe.status_code or 0)
            if code in (200, 302, 401, 403) and (
                "omcishell" in text
                or "login" in text
                or code == 200
            ):
                found_path = handler
                break

        if not found_path:
            return False

        self.set_info(
            severity="high",
            reason="Tenda/Boa formImportOMCIShell handler surface detected",
            endpoint=found_path,
            confidence="medium",
            related_cve="CVE-2021-44132",
        )
        return True