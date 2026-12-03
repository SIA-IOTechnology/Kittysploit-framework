#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Probe DNP3 unsolicited / class-3 style event reporting."""

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.ics_scanner_client import Ics_scanner_client
from lib.protocols.ics.ics_session_mixin import Dnp3SessionMixin


class Module(Post, Ics_scanner_client, Dnp3SessionMixin):
    __info__ = {
        "name": "DNP3 Unsolicited Event Probe",
        "description": (
            "Tests whether the outstation allows unsolicited responses and "
            "runs a focused integrity sample for class 3 analog events."
        ),
        "author": "KittySploit Team",
        "session_type": [SessionType.DNP3, SessionType.SHELL],
        "tags": ["ics", "dnp3", "gather", "post"],
        "agent": {"risk": "active", "approval_required": True, "effects": ["network_probe"]},
    }

    port = OptPort(ICS_PROTOCOL_PORTS["dnp3"], "DNP3 TCP port", True)
    analog_count = OptInteger(12, "Analog points to sample in integrity poll", False)

    def check(self):
        if self._resolve_session():
            return True
        return bool(self._host())

    def run(self):
        client = self.open_dnp3()
        unsol = False
        try:
            unsol = bool(client.unsolicited_probe())
        except Exception as exc:
            print_warning(f"unsolicited_probe: {exc}")

        result = client.integrity_poll(analog_count=int(self.analog_count or 12))
        print_info("=" * 80)
        print_status(f"DNP3 unsolicited_enabled={unsol}")
        for key, val in (result.class_results or {}).items():
            if "class3" in key or "analog" in key:
                print_info(f"  class {key}: {val}")
        for key, val in (result.points or {}).items():
            if "analog" in key or "class3" in key:
                print_info(f"  points {key}: {val}")
        print_success("DNP3 event probe complete")
        return True