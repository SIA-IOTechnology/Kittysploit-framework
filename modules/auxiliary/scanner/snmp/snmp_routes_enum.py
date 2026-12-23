#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP routing table enumeration (ipRouteTable)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.scanner.snmp.client import SnmpScannerMixin


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMP IP Routes Enumeration",
        "description": "Walks ipRouteTable to list destination/next-hop pairs via SNMP.",
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "network", "routes"],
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
    max_routes = OptInteger(48, "Maximum routes to collect", required=False)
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
        ).collect_routes(max_routes=int(self.max_routes or 48))
        if data.get("error"):
            print_error(str(data["error"]))
            return data

        routes = data.get("routes") or []
        print_success(f"Collected {len(routes)} route(s)")
        for route in routes[:15]:
            print_info(f"  {route.get('destination')} via {route.get('next_hop')}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data