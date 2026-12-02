#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-125444 — King Addons unauthenticated faceted filters AJAX."""

from __future__ import annotations

import json
import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Auxiliary, Http_client):
    __info__ = {
        "name": "King Addons CVE-2026-125444 AJAX probe",
        "description": (
            "POST king_addons_faceted_filters with attacker widget_id "
            "(expects Widget not found JSON)."
        ),
        "author": ["KittySploit Team"],
        "cve": ["CVE-2026-125444"],
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-125444"],
        "tags": ["wordpress", "cve-2026-125444", "auxiliary"],
        "agent": {
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": [
                    "scanner/http/wp_king_addons_cve_2026_125444_detect",
                ],
            },
        },
    }

    def run(self):
        home = self.http_request("GET", "/", allow_redirects=True)
        if not home:
            print_error("Homepage failed")
            return False
        m = re.search(
            r'KingAddonsFacetedFilters = \{"ajaxUrl":"[^"]*","action":"king_addons_faceted_filters","nonce":"([a-zA-Z0-9]{10})"',
            home.text or "",
        )
        if not m:
            print_error("Nonce not found")
            return False
        nonce = m.group(1)
        from urllib.parse import quote

        payload = json.dumps(
            {"query_id": "q1", "widget_id": "abc123def", "post_id": -1},
            separators=(",", ":"),
        )
        data = (
            "action=king_addons_faceted_filters"
            f"&nonce={nonce}"
            f"&payload={quote(payload)}"
        )
        r = self.http_request(
            "POST",
            "/wp-admin/admin-ajax.php",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data=data,
            allow_redirects=False,
        )
        if not r or int(r.status_code or 0) != 200:
            print_error("AJAX failed")
            return False
        body = r.text or ""
        if '{"success":false,"data":{"message":"Widget not found."}}' not in body:
            print_error("Unexpected AJAX body")
            return False
        print_success("King Addons faceted filters accepts unauth widget probe")
        self.set_info(severity="medium", cve="CVE-2026-125444")
        return True