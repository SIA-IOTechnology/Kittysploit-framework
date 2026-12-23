#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Microsoft SQL Server TDS prelogin enumeration without credentials."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.mssql.detectors import probe_mssql


class Module(Auxiliary, Tcp_scanner_client):
    __info__ = {
        "name": "MSSQL Prelogin Enumeration",
        "description": (
            "Sends a TDS PRELOGIN packet to detect MSSQL and read encryption "
            "requirements and version hints from the server response."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "mssql", "database", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "mssql"},
                    {"capability": "db_surface", "from_detail": "encryption"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/mssql/enum_impersonate",
                ],
            },
        },
    }

    port = OptPort(1433, "MSSQL port", True)
    output_file = OptString("", "Optional JSON output", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 1433)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} closed")
            return {"error": "port_closed"}

        probe = probe_mssql(host, port=port, timeout=float(self._timeout()))
        data = dict(probe)
        data["target"] = host

        if not probe.get("detected"):
            print_error(probe.get("error") or "TDS prelogin failed")
            return data

        print_success(f"MSSQL TDS on {host}:{port}")
        if probe.get("version_hint"):
            print_info(f"Version hint: {probe['version_hint']}")
        print_info(f"Encryption mode: {probe.get('encryption', 'unknown')}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data