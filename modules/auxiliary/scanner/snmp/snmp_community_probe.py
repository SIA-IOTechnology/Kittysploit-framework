#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Probe SNMP v1/v2c communities and collect basic system information."""

from __future__ import annotations

import json

from kittysploit import *
from lib.scanner.snmp.client import DEFAULT_COMMUNITIES, SnmpScannerMixin


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMP Community Probe",
        "description": "Tests SNMP v1/v2c community strings and collects basic system information.",
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "enum", "misconfig"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 8,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "credentials"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "snmp_community", "from_detail": "valid_communities"},
                    {"capability": "service_identified", "from_detail": "snmp"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/snmp/snmp_sysinfo",
                    "auxiliary/scanner/snmp/snmp_write_probe",
                    "auxiliary/scanner/snmp/snmp_routes_enum",
                    "auxiliary/scanner/snmp/snmp_arp_enum",
                    "auxiliary/scanner/snmp/snmp_software_enum",
                    "scanner/udp/snmp_win32_users",
                    "scanner/udp/snmp_ios_config",
                ],
            },
        },
    }

    target = OptString("", "Target hostname or IP", required=True)
    port = OptPort(161, "SNMP UDP port", required=True)
    communities = OptString(
        "public,private,community,manager,cisco,admin,default",
        "Comma-separated community strings",
        required=False,
    )
    communities_file = OptFile("", "Optional file with one community per line", required=False)
    version = OptChoice("2", "SNMP version", required=True, choices=["1", "2"])
    timeout = OptPort(5, "SNMP timeout in seconds", required=False, advanced=True)
    output_file = OptString("", "Optional JSON output file", required=False)

    def _community_list(self):
        import os

        path = str(self.communities_file or "").strip()
        if path and os.path.isfile(path):
            values = []
            with open(path, "r", encoding="utf-8", errors="ignore") as fp:
                for raw in fp:
                    line = raw.strip()
                    if line and not line.startswith("#"):
                        values.append(line)
            if values:
                return values
        raw = str(self.communities or "").strip()
        if not raw:
            return list(DEFAULT_COMMUNITIES)
        values = [item.strip() for item in raw.split(",") if item.strip()]
        return values or list(DEFAULT_COMMUNITIES)

    def run(self):
        host = str(self.target or "").strip()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 161)
        communities = self._community_list()
        ver = 0 if str(self.version) == "1" else 1
        print_info(f"Probing SNMP communities on {host}:{port} ({len(communities)} strings)")

        data = self.snmp_scanner(
            host=host,
            port=port,
            version=ver,
            timeout=float(self.timeout or 5),
        ).probe_communities(communities)
        if data.get("error"):
            if data["error"] == "pysnmp_not_installed":
                print_error("pysnmp is not available — install pysnmp")
            else:
                print_error(str(data["error"]))
            if self.output_file:
                self._save_output(data)
            return data

        valid = data.get("valid_communities") or []
        if not valid:
            print_info("No valid SNMP community found")
        else:
            print_warning(f"Valid SNMP communities: {', '.join(valid)}")
            for entry in data.get("systems") or []:
                community = entry.get("community")
                system = entry.get("system") or {}
                name = system.get("system_name") or system.get("system_description") or "unknown"
                print_success(f"[{community}] {str(name)[:120]}")

        if self.output_file:
            self._save_output(data)
        return data

    def _save_output(self, data):
        try:
            with open(str(self.output_file), "w", encoding="utf-8") as fp:
                json.dump(data, fp, indent=2)
            print_success(f"Results saved to {self.output_file}")
        except Exception as exc:
            print_error(f"Failed to save output: {exc}")