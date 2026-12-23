#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP system and network enumeration via a known community."""

from __future__ import annotations

import json

from kittysploit import *
from lib.scanner.snmp.client import SnmpScanner, SnmpScannerMixin


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMP System Enumeration",
        "description": (
            "Reads standard system/network OIDs and interface names via SNMP v1/v2c "
            "using a supplied community string."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 6,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
        },
    }

    target = OptString("", "Target hostname or IP", required=True)
    port = OptPort(161, "SNMP UDP port", required=True)
    community = OptString("public", "SNMP community string", required=True)
    version = OptChoice("2", "SNMP version", required=True, choices=["1", "2"])
    timeout = OptInteger(5, "Timeout in seconds", required=False, advanced=True)
    walk_interfaces = OptBool(True, "Walk IF-MIB interface descriptions", required=False)
    output_file = OptString("", "Optional JSON output", required=False)

    def run(self):
        if not SnmpScanner.available():
            print_error("pysnmp is not available")
            return {"error": "pysnmp_not_installed"}

        host = str(self.target or "").strip()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        ver = 0 if str(self.version) == "1" else 1
        scanner = self.snmp_scanner(host=host, community=str(self.community or "public"), version=ver)
        info = scanner.get_system_info()
        if info.get("error"):
            print_error("SNMP sysDescr probe failed — check community/version")
            return {"error": info["error"]}

        data = {
            "target": host,
            "port": int(self.port or 161),
            "community": str(self.community),
            "system": info.get("system") or {},
            "network": info.get("network") or {},
            "snmp_stats": info.get("snmp_stats") or {},
            "interfaces": [],
        }

        sys_block = data["system"]
        sysdesc = sys_block.get("system_description", "")
        sysname = sys_block.get("system_name", "")
        print_success(f"SNMP access OK — {sysname or str(sysdesc)[:80]}")

        if bool(self.walk_interfaces):
            data["interfaces"] = scanner.walk_interfaces(max_results=32)
            if data["interfaces"]:
                print_info(f"Collected {len(data['interfaces'])} interface description(s)")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data