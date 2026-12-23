#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test SNMP community write access (sysLocation SET + restore)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.scanner.snmp.client import SnmpScannerMixin


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMP Write Access Probe",
        "description": (
            "Attempts a benign SET on sysLocation.0 to detect writable SNMP "
            "communities (typical misconfiguration with 'private'). Restores the "
            "original value when the test succeeds."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "misconfig", "write"],
        "agent": {
            "risk": "active",
            "effects": ["configuration_change"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": True,
            "produces": ["risk_signals"],
            "chain": {
                "consumes_capabilities": ["snmp_community"],
            },
        },
    }

    target = OptString("", "Target hostname or IP", required=True)
    port = OptPort(161, "SNMP UDP port", required=True)
    community = OptString("private", "Community to test for write access", required=True)
    version = OptChoice("2", "SNMP version", required=True, choices=["1", "2"])
    timeout = OptInteger(5, "Timeout in seconds", required=False, advanced=True)
    output_file = OptString("", "Optional JSON output", required=False)

    def run(self):
        host = str(self.target or "").strip()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        ver = 0 if str(self.version) == "1" else 1
        print_warning(
            f"SNMP write probe on {host} (community={self.community}) — restores sysLocation after success"
        )
        data = self.snmp_scanner(
            host=host,
            port=int(self.port or 161),
            community=str(self.community or "private"),
            version=ver,
            timeout=float(self.timeout or 5),
        ).probe_write_access()
        if data.get("error"):
            print_info(f"Not writable or probe failed: {data['error']}")
        if data.get("writable"):
            print_error(f"Community {self.community!r} has SNMP write access on sysLocation")
            self.set_info(severity="high", snmp_writable=True, community=str(self.community))

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data