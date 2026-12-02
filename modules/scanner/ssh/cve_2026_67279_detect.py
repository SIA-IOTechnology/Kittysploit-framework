#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MikroTik RouterOS SSH pre-auth rekey bypass surface (CVE-2026-67279)."""

from __future__ import annotations

import socket

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client

_BANNER_NEEDLES = ("mikrotik", "routeros", "rosssh")


class Module(Scanner, Tcp_scanner_client):
    __info__ = {
        "name": "MikroTik RouterOS SSH CVE-2026-67279 detect",
        "description": (
            "Fingerprint MikroTik RouterOS SSH (CVE-2026-67279 pre-authentication rekey "
            "state bypass). Confirms SSH banner only — chain to RouterOS exploit modules."
        ),
        "author": ["KittySploit Team", "Securin/nuclei-templates"],
        "severity": "medium",
        "cve": "CVE-2026-67279",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-67279",
        ],
        "tags": ["scanner", "ssh", "tcp", "mikrotik", "routeros", "cve-2026-67279"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/linux/http/mikrotik_routeros_cve_2026_84411_jsproxy",
                ],
            },
        },
    }

    port = OptPort(22, "SSH port", required=False)

    def run(self):
        host = self._host()
        port = int(self._port() or 22)
        if not host:
            return False
        try:
            with socket.create_connection((host, port), timeout=8) as sock:
                sock.settimeout(5)
                banner = sock.recv(256).decode(errors="replace")
        except OSError:
            return False
        low = banner.lower()
        if not any(n in low for n in _BANNER_NEEDLES):
            return False
        self.set_info(
            severity="medium",
            cve="CVE-2026-67279",
            reason=f"MikroTik RouterOS SSH banner: {banner.strip()[:120]}",
            confidence="medium",
        )
        return True