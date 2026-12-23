#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MySQL/MariaDB handshake fingerprint (version, TLS capability) without login."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.mysql.detectors import fingerprint_mysql


class Module(Auxiliary, Tcp_scanner_client):
    __info__ = {
        "name": "MySQL Handshake Enumeration",
        "description": (
            "Reads the initial MySQL handshake packet to extract server version "
            "and whether the server advertises SSL/TLS support."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "mysql", "mariadb", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "mysql"},
                    {"capability": "db_surface", "from_detail": "version"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/mysql/mysql_login_bruteforce",
                    "scanner/tcp/mysql_detect",
                ],
            },
        },
    }

    port = OptPort(3306, "MySQL port", True)
    output_file = OptString("", "Optional JSON output", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 3306)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} closed")
            return {"error": "port_closed"}

        fp = fingerprint_mysql(host, port=port, timeout=float(self._timeout()))
        data = dict(fp)
        data["target"] = host
        data["port"] = port

        if not fp.get("success"):
            print_error("MySQL handshake not recognized")
            return data

        version = fp.get("Version", "?")
        print_success(f"MySQL/MariaDB on {host}:{port}")
        print_info(f"Version string: {version}")
        print_info(f"TLS: {fp.get('TLS', 'unknown')}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp_out:
                    json.dump(data, fp_out, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data