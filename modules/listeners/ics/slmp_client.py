#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Mitsubishi SLMP bind listener — MC Protocol 3E session."""

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.slmp_client import SlmpClient, identify_slmp_device


class Module(Listener):
    __info__ = {
        "name": "Mitsubishi SLMP Client",
        "description": "Connects to a MELSEC PLC via MC Protocol 3E (SLMP) and opens an interactive session",
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.SLMP,
        "protocol": "slmp",
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "produces": ["tech_hints", "endpoints"],
            "chain": {
                "produces_capabilities": ["ot_assets", "slmp"],
                "suggested_followups": ["post/ics/slmp/gather/read_device"],
            },
        },
    }

    rhost = OptString("127.0.0.1", "Target MELSEC PLC host", True)
    rport = OptPort(ICS_PROTOCOL_PORTS["slmp"], "SLMP TCP port", True)

    def run(self):
        host = str(self.rhost).strip()
        port = int(self.rport)
        timeout = float(self.timeout or 5)

        print_status(f"Connecting to Mitsubishi SLMP {host}:{port}...")
        probe = identify_slmp_device(host, timeout, ports=[port, 5007, 5000])
        if not probe.reachable:
            print_error(f"SLMP not reachable on {host}")
            return False

        use_port = probe.port
        client = SlmpClient(host, use_port, timeout)
        if not client.connect():
            print_error("TCP reconnect failed")
            return False

        print_success(f"SLMP session on {host}:{use_port}")
        additional_data = {
            "host": host,
            "port": use_port,
            "protocol": "slmp",
            "platform": "ics",
            "timeout": timeout,
        }
        if probe.sample:
            additional_data["last_end_code"] = probe.sample.end_code
        return (client, host, use_port, additional_data)

    def shutdown(self):
        return True