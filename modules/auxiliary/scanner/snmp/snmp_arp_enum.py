#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP ARP / neighbor table (ipNetToMediaTable)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.scanner.snmp.client import SnmpScannerMixin


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMP ARP Table Enumeration",
        "description": (
            "Reads ipNetToMediaTable via SNMP to recover IP/MAC neighbor mappings "
            "useful for internal network mapping."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "network", "arp"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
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
    max_entries = OptInteger(64, "Max ARP entries", required=False)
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
        ).collect_arp_neighbors(max_entries=int(self.max_entries or 64))
        if data.get("error"):
            print_error(str(data["error"]))
            return data

        neighbors = data.get("neighbors") or []
        print_success(f"Collected {len(neighbors)} neighbor entry(ies)")
        for entry in neighbors[:20]:
            print_info(f"  {entry.get('ip') or '?'} -> {entry.get('mac')}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data