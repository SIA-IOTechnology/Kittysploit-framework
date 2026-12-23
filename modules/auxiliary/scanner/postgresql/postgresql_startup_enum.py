#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PostgreSQL startup message probe (auth method, no password spray)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.postgresql.detectors import probe_postgresql


class Module(Auxiliary, Tcp_scanner_client):
    __info__ = {
        "name": "PostgreSQL Startup Enumeration",
        "description": (
            "Sends a PostgreSQL startup packet and records whether authentication "
            "is required and which method is offered (md5, SCRAM, trust, etc.)."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "postgresql", "database", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "postgresql"},
                    {"capability": "db_surface", "from_detail": "auth_method"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/postgresql/postgresql_login_bruteforce",
                ],
            },
        },
    }

    port = OptPort(5432, "PostgreSQL port", True)
    user = OptString("postgres", "Username in startup packet", False)
    database = OptString("postgres", "Database name in startup packet", False)
    output_file = OptString("", "Optional JSON output", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 5432)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} closed")
            return {"error": "port_closed"}

        probe = probe_postgresql(
            host,
            port=port,
            timeout=float(self._timeout()),
            user=str(self.user or "postgres"),
            database=str(self.database or "postgres"),
        )
        data = dict(probe)
        data["target"] = host
        data["port"] = port

        if not probe.get("detected"):
            print_error(probe.get("error") or "PostgreSQL probe failed")
            return data

        print_success(f"PostgreSQL on {host}:{port}")
        print_info(f"Auth method: {probe.get('auth_method', '?')}")
        if probe.get("auth_required") is False:
            print_warning("Server may allow trust authentication for this user/db pair")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data