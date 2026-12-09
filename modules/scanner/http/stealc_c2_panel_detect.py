#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""StealC information-stealer C2 admin panel fingerprint (v1/v2)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.stealc_panel import StealcPanel


class Module(Scanner, Http_client, StealcPanel):
    __info__ = {
        "name": "StealC C2 Panel - Detect",
        "description": (
            "Fingerprints StealC malware C2 control panels (v1 PHP api.php bot gateway, "
            "v2 randomized gateway + stealc_v2 UI). Includes a safe unauthenticated "
            "POST probe against the v1 bot API when present."
        ),
        "author": ["Mustafa Oztas", "KittySploit Team"],
        "severity": "info",
        "references": [
            "https://github.com/MustafaOztas/stealc-c2-zero-click-rce",
            "https://www.zscaler.com/blogs/security-research/i-stealc-you-tracking-rapid-changes-stealc",
        ],
        "tags": ["web", "scanner", "panel", "c2", "stealer", "stealc", "malware"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 5,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "scanner/http/stealc_c2_surface_detect",
                    "exploits/linux/http/stealc_c2_v2_zipslip_rce",
                    "exploits/linux/http/stealc_c2_v1_command_injection_rce",
                ],
            },
        },
    }

    gateway_path = OptString("", "Known v2 bot gateway path (optional)", required=False)

    def run(self):
        version = ""
        gateway = str(self.gateway_path or "").strip()
        for path in ("/admin/", "/admin/login.php", "/admin/main.php", "/"):
            resp = self.http_request("GET", path, allow_redirects=True)
            if not resp or int(resp.status_code or 0) not in (200, 302, 401):
                continue
            body = resp.text or ""
            if not self.is_stealc_panel(body):
                continue
            version = self.detect_version(body) or "v1"
            if version == "v2" and not gateway:
                gateway = self.discover_v2_gateway_path() or ""
            self.set_info(
                severity="info",
                reason=f"StealC C2 panel detected ({version})",
                path=path,
                version=version,
                gateway=gateway or None,
            )
            return True

        if self.probe_v1_bot_api():
            self.set_info(
                severity="info",
                reason="StealC v1-style bot API reachable at /api.php",
                path=self.V1_BOT_API_PATH,
                version="v1",
            )
            return True

        if gateway:
            token, data = self.v2_create_bot(gateway)
            if token:
                self.set_info(
                    severity="info",
                    reason="StealC v2 bot gateway accepts create (access_token issued)",
                    path=gateway,
                    version="v2",
                )
                return True
            opcode = (data or {}).get("opcode") if data else None
            if opcode in ("success", "blocked", "error"):
                self.set_info(
                    severity="info",
                    reason=f"StealC v2 gateway responded (opcode={opcode})",
                    path=gateway,
                    version="v2",
                )
                return True
        return False