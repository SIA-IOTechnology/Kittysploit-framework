#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-155219 — Linksys JNAP StopBlinkingNodeLed injection surface (1.0.14 mesh)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.linksys_jnap import Linksys_jnap


class Module(Scanner, Http_client, Linksys_jnap):
    __info__ = {
        "name": "Linksys JNAP CVE-2026-155219 StopBlinkingNodeLed Detect",
        "description": (
            "Passive JNAP fingerprint for CVE-2026-155219: MX6200 / MBE7000 / LN1400 "
            "firmware 1.0.14.x exposing nodes/setup/StopBlinkingNodeLed. "
            "Exploitation requires admin credentials (see exploit module)."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": ["CVE-2026-155219"],
        "references": [
            "https://github.com/vuln-1/vuln/blob/main/Linksys/MX6200_V1.0.14.216738/report-1.md",
        ],
        "tags": [
            "web",
            "scanner",
            "linksys",
            "jnap",
            "router",
            "iot",
            "cve-2026-155219",
            "cmdi",
        ],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "exploits/linux/router/linksys_jnap_cve_2026_155219_rce",
                    "scanner/http/linksys_wifi_detect",
                ],
            },
        },
    }

    port = OptPort(80, "HTTP management port")
    ssl = OptBool(False, "Use HTTPS", required=False)

    def run(self):
        reach_ok, reach_reason = self.jnap_probe_endpoint()
        if not reach_ok:
            return False

        info_ok, info, err = self.jnap_get_device_info()
        if not info_ok:
            print_status(f"JNAP reachable but GetDeviceInfo failed: {err}")
            return False

        fw_ok, fw_reason = self.looks_like_vulnerable_firmware(info)
        if not fw_ok:
            return False

        self.set_info(
            severity="high",
            cve="CVE-2026-155219",
            reason=(
                f"Linksys JNAP StopBlinkingNodeLed cmdi surface ({fw_reason}; {reach_reason})"
            ),
            confidence="high" if "StopBlinking" in fw_reason else "medium",
            endpoint="/JNAP/",
        )
        return True