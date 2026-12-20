#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""EtherNet/IP bind listener — opens a CIP session for interactive assessment."""

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.enip_client import EnipCipClient, list_identity


class Module(Listener):
    __info__ = {
        "name": "EtherNet/IP CIP Client",
        "description": (
            "Connects to an EtherNet/IP target, registers a CIP session, "
            "and creates an interactive ENIP shell session"
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.ENIP,
        "protocol": "enip",
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "produces": ["tech_hints", "endpoints"],
            "chain": {
                "produces_capabilities": ["ot_assets", "enip"],
                "suggested_followups": [
                    "post/ics/enip/gather/tag_browser",
                    "post/ics/enip/gather/tag_enumeration",
                ],
            },
        },
    }

    rhost = OptString("127.0.0.1", "Target EtherNet/IP host", True)
    rport = OptPort(ICS_PROTOCOL_PORTS["enip"], "EtherNet/IP TCP/UDP port", True)

    def run(self):
        host = str(self.rhost).strip()
        port = int(self.rport)
        timeout = float(self.timeout or 5)

        print_status(f"Probing EtherNet/IP {host}:{port}...")
        identity = None
        devices = list_identity(host, port, timeout)
        if devices:
            identity = devices[0]
            print_success(
                f"List Identity: vendor={identity.vendor_name} "
                f"product={identity.product_name!r} rev={identity.revision}"
            )
        else:
            print_warning("No List Identity response (TCP CIP may still work)")

        client = EnipCipClient(host, port, timeout)
        if not client.open_session():
            print_error(f"EtherNet/IP session registration failed for {host}:{port}")
            return False

        print_success("EtherNet/IP CIP session registered")
        additional_data = {
            "host": host,
            "port": port,
            "protocol": "enip",
            "platform": "ics",
            "timeout": timeout,
            "session_registered": True,
            "cip_reachable": True,
        }
        if identity:
            additional_data.update(
                {
                    "vendor_id": identity.vendor_id,
                    "vendor_name": identity.vendor_name,
                    "product_name": identity.product_name,
                    "product_code": identity.product_code,
                    "device_type": identity.device_type,
                    "revision": identity.revision,
                    "serial_number": identity.serial_number,
                }
            )
        return (client, host, port, additional_data)

    def shutdown(self):
        return True