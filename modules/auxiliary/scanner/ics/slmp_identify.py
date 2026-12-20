#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.ics_scanner_client import Ics_scanner_client
from lib.protocols.ics.slmp_client import (
    describe_slmp_end_code,
    format_slmp_words,
    identify_slmp_device,
)


class Module(Auxiliary, Ics_scanner_client):
    __info__ = {
        "name": "Mitsubishi SLMP identify",
        "description": (
            "Detect MELSEC PLCs using MC Protocol 3E (SLMP) on TCP 5007/5000 "
            "via batch word read of D registers (read-only)."
        ),
        "author": "KittySploit Team",
        "tags": ["ics", "slmp", "mc-protocol", "mitsubishi", "melsec", "plc", "ot"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["endpoints", "tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "slmp", "from_detail": ""},
                    {"capability": "ot_assets", "from_detail": ""},
                ],
                "suggested_followups": [
                    "listeners/ics/slmp_client",
                    "post/ics/slmp/gather/read_device",
                ],
            },
        },
    }

    port = OptPort(ICS_PROTOCOL_PORTS["slmp"], "Primary SLMP port (also tries 5000)", True)

    def check(self):
        host = self._host()
        if not host:
            return {"vulnerable": False, "reason": "target not set", "confidence": "low"}
        return {"vulnerable": True, "reason": "ready to probe SLMP", "confidence": "low"}

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return False

        primary = int(self.port or ICS_PROTOCOL_PORTS["slmp"])
        ports = [primary] if primary != 5000 else [5007, 5000]
        if 5000 not in ports:
            ports.append(5000)
        if 5007 not in ports:
            ports.insert(0, 5007)

        print_status(f"Probing Mitsubishi SLMP on {host} (ports {ports})...")
        result = identify_slmp_device(host, self._timeout(), ports=ports)
        if not result.reachable or not result.sample:
            print_error(f"SLMP not detected ({result.error})")
            return False

        sample = result.sample
        print_success(f"SLMP on {host}:{result.port}")
        if sample.success:
            words = format_slmp_words(sample.data)
            preview = ", ".join(str(w) for w in words[:8])
            print_info(f"  D0.. sample (LE words)=[{preview}]")
        else:
            print_warning(
                f"  SLMP replied with end code {describe_slmp_end_code(sample.end_code)}"
            )

        self.vulnerability_info = {
            "slmp": True,
            "port": result.port,
            "end_code": sample.end_code,
        }
        return True