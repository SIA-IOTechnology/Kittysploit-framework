#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GeoServer WFS service-prefix bypass surface (CVE-2026-129243)."""

from __future__ import annotations

import uuid

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.geoserver.wfs_stored_query import create_stored_query_body, geoserver_path


class Module(Scanner, Http_client):
    __info__ = {
        "name": "GeoServer CVE-2026-129243 surface detect",
        "description": (
            "Fingerprints GeoServer WFS and confirms anonymous CreateStoredQuery "
            "is denied on plain WFS (bypass proof in auxiliary module)."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-129243",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-129243"],
        "tags": ["web", "scanner", "geoserver", "wfs", "cve-2026-129243", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/geoserver_cve_2026_129243_stored_query_bypass",
                ],
            },
        },
    }

    def run(self):
        wfs = geoserver_path(self.path or "/", "geoserver", "wfs")
        cap = self.http_request(
            "GET",
            f"{wfs}?service=WFS&request=GetCapabilities",
            allow_redirects=False,
        )
        blob = (cap.text or "").lower() if cap else ""
        if not cap or (int(cap.status_code or 0) != 200 and "wfs" not in blob):
            web = self.http_request("GET", geoserver_path(self.path or "/", "geoserver", "web"),)
            if not web or "geoserver" not in (web.text or "").lower():
                return False
        qid = f"kittyprobe-{uuid.uuid4().hex[:8]}"
        denied = self.http_request(
            "POST",
            wfs,
            headers={"Content-Type": "application/xml"},
            data=create_stored_query_body("WFS", qid),
            allow_redirects=False,
        )
        if not denied or int(denied.status_code or 0) not in (401, 403):
            return False
        self.set_info(
            severity="high",
            cve="CVE-2026-129243",
            reason="GeoServer WFS denies anon CreateStoredQuery (x/WFS bypass likely)",
            confidence="medium",
        )
        return True