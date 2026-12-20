#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.fins_client import (
    FINS_DEFAULT_PORT,
    describe_controller_status,
    format_fins_words,
    identify_fins_device,
)
from lib.protocols.ics.ics_scanner_client import Ics_scanner_client


class Module(Auxiliary, Ics_scanner_client):
    __info__ = {
        "name": "Omron FINS identify",
        "description": (
            "Detect Omron PLCs speaking FINS on TCP/UDP port 9600 using "
            "Controller Status and DM memory area read probes (read-only)."
        ),
        "author": "KittySploit Team",
        "tags": ["ics", "fins", "omron", "plc", "ot", "enumeration"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["endpoints", "tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "fins", "from_detail": ""},
                    {"capability": "ot_assets", "from_detail": ""},
                ],
                "suggested_followups": [
                    "listeners/ics/fins_client",
                    "post/ics/fins/gather/read_memory",
                ],
            },
        },
    }

    port = OptPort(ICS_PROTOCOL_PORTS["fins"], "FINS TCP/UDP port", True)
    dest_node = OptInteger(0, "FINS destination node (0 = auto from IP last octet)", False)
    transport = OptString("auto", "auto, udp, or tcp", False, advanced=True)

    def check(self):
        host = self._host()
        if not host:
            return {"vulnerable": False, "reason": "target not set", "confidence": "low"}
        return {"vulnerable": True, "reason": "ready to probe FINS", "confidence": "low"}

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return False

        node = int(self.dest_node or 0) or None
        print_status(f"Probing Omron FINS on {host}:{self._port()}...")
        result = identify_fins_device(host, self._port(), self._timeout(), dest_node=node)

        if not result.reachable:
            print_error(f"FINS not reachable on {host}:{self._port()} ({result.error})")
            return False

        status = result.controller_status
        if status and status.success:
            print_success(
                f"FINS {result.transport} — CPU status OK (dest node {result.dest_node})"
            )
            if status.data:
                print_info(f"  {describe_controller_status(status.data)}")
        elif status and status.raw:
            print_warning(
                f"FINS {result.transport} responded (end code 0x{status.end_code:04X}) "
                f"dest node {result.dest_node}"
            )
        else:
            print_error("No valid FINS response")
            return False

        dm = result.dm_sample
        if dm and dm.success and dm.data:
            words = format_fins_words(dm.data)
            preview = ", ".join(str(w) for w in words[:8])
            print_info(f"  DM0.. sample words=[{preview}]")

        self.vulnerability_info = {
            "fins": True,
            "transport": result.transport,
            "dest_node": result.dest_node,
            "port": int(self.port or FINS_DEFAULT_PORT),
        }
        return True