#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""All-in-One Video Gallery < 5.1.1 surface (CVE-2026-120409)."""

from __future__ import annotations

import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress

_README = "/wp-content/plugins/all-in-one-video-gallery/readme.txt"


class Module(Scanner, Http_client):
    __info__ = {
        "name": "AIO Video Gallery CVE-2026-120409 surface detect",
        "description": (
            "Detects all-in-one-video-gallery plugin <= 5.1.0. "
            "Protected video source leak is in the auxiliary module."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": "CVE-2026-120409",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-120409"],
        "tags": ["web", "scanner", "wordpress", "cve-2026-120409"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/admin/http/wp_aiovg_cve_2026_120409_video_disclosure",
                ],
            },
        },
    }

    def run(self):
        r = self.http_request("GET", _README, allow_redirects=False)
        if r and int(r.status_code or 0) == 200:
            m = re.search(r"(?i)Stable tag:\s*([0-9.]+)", r.text or "")
            if m and Wordpress.wp_version_to_tuple(m.group(1)) < Wordpress.wp_version_to_tuple(
                "5.1.1"
            ):
                self.set_info(
                    severity="high",
                    cve="CVE-2026-120409",
                    reason=f"AIO Video Gallery {m.group(1)} vulnerable",
                    version=m.group(1),
                    confidence="high",
                )
                return True
        api = self.http_request("GET", "/wp-json/wp/v2/aiovg_videos?per_page=1", allow_redirects=False)
        if api and int(api.status_code or 0) == 200 and "aiovg" in (api.text or "").lower():
            self.set_info(
                severity="high",
                cve="CVE-2026-120409",
                reason="aiovg_videos REST route present",
                confidence="medium",
            )
            return True
        return False