#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Omron FINS bind listener — interactive FINS session on port 9600."""

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.fins_client import FinsClient, describe_controller_status, identify_fins_device


class Module(Listener):
    __info__ = {
        "name": "Omron FINS Client",
        "description": "Connects to an Omron PLC via FINS and opens an interactive FINS shell session",
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.FINS,
        "protocol": "fins",
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "produces": ["tech_hints", "endpoints"],
            "chain": {
                "produces_capabilities": ["ot_assets", "fins"],
                "suggested_followups": ["post/ics/fins/gather/read_memory"],
            },
        },
    }

    rhost = OptString("127.0.0.1", "Target Omron PLC host", True)
    rport = OptPort(ICS_PROTOCOL_PORTS["fins"], "FINS port", True)
    dest_node = OptInteger(0, "FINS destination node (0 = auto)", False)
    transport = OptString("auto", "auto, udp, or tcp", False)

    def run(self):
        host = str(self.rhost).strip()
        port = int(self.rport)
        timeout = float(self.timeout or 5)
        node = int(self.dest_node or 0) or None

        print_status(f"Connecting to Omron FINS {host}:{port}...")
        probe = identify_fins_device(host, port, timeout, dest_node=node)
        if not probe.reachable:
            print_error(f"FINS connection failed for {host}:{port}")
            return False

        client = FinsClient(
            host,
            port,
            timeout,
            dest_node=probe.dest_node,
            transport=str(self.transport or "auto"),
        )
        if not client.connect(probe.transport):
            print_error("Could not open FINS transport")
            return False

        status = probe.controller_status
        if status and status.success and status.data:
            print_success(describe_controller_status(status.data))
        else:
            print_success(f"FINS session on {probe.transport} (node {probe.dest_node})")

        additional_data = {
            "host": host,
            "port": port,
            "protocol": "fins",
            "platform": "ics",
            "timeout": timeout,
            "transport": client._mode,
            "dest_node": probe.dest_node,
            "source_node": client.source_node,
        }
        if status and status.data:
            additional_data["controller_status_hex"] = status.data[:32].hex()
        return (client, host, port, additional_data)

    def shutdown(self):
        return True