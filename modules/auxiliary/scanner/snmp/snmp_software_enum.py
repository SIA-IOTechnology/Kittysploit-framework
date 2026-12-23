#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP installed software inventory (HOST-RESOURCES-MIB)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.scanner.snmp.client import SnmpScannerMixin


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMP Installed Software Enumeration",
        "description": (
            "Walks hrSWInstalledTable when exposed by the agent to list installed "
            "packages/software names."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "inventory", "software"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "consumes_capabilities": ["snmp_community"],
            },
        },
    }

    target = OptString("", "Target hostname or IP", required=True)
    port = OptPort(161, "SNMP UDP port", required=True)
    community = OptString("public", "SNMP community", required=True)
    version = OptChoice("2", "SNMP version", required=True, choices=["1", "2"])
    timeout = OptInteger(5, "Timeout", required=False, advanced=True)
    max_packages = OptInteger(40, "Max package names", required=False)
    output_file = OptString("", "Optional JSON output", required=False)

    def run(self):
        host = str(self.target or "").strip()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        ver = 0 if str(self.version) == "1" else 1
        data = self.snmp_scanner(
            host=host,
            port=int(self.port or 161),
            community=str(self.community or "public"),
            version=ver,
            timeout=float(self.timeout or 5),
        ).collect_software(max_packages=int(self.max_packages or 40))
        if data.get("error"):
            print_error(str(data["error"]))
            return data

        packages = data.get("packages") or []
        if not packages:
            print_info("No hrSWInstalledTable data (agent may not implement HOST-RESOURCES-MIB)")
        else:
            print_success(f"Collected {len(packages)} software name(s)")
            for name in packages[:20]:
                print_info(f"  {name}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data