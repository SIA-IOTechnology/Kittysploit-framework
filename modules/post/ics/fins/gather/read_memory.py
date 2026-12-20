#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.ics.fins_client import format_fins_words
from lib.protocols.ics.ics_session_mixin import FinsSessionMixin


class Module(Post, FinsSessionMixin):
    __info__ = {
        "name": "FINS memory area read",
        "description": "Read Omron PLC memory (DM/CIO/HR/…) via an active FINS session",
        "author": "KittySploit Team",
        "session_type": SessionType.FINS,
        "tags": ["ics", "fins", "omron", "gather", "memory"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
        },
    }

    area = OptString("DM", "Memory area: DM, CIO, WR, HR, AR", True)
    address = OptInteger(0, "Word address", True)
    count = OptInteger(8, "Number of words to read", True)

    def check(self):
        if not str(self.session_id or "").strip():
            print_error("Valid FINS session required")
            return False
        return True

    def run(self):
        try:
            client = self.get_fins_client()
        except RuntimeError as exc:
            print_error(str(exc))
            return False

        area = str(self.area or "DM").upper()
        address = int(self.address or 0)
        count = int(self.count or 1)
        result = client.read_memory_area(area, address, count)
        if not result.success:
            print_error(result.error or f"FINS end code 0x{result.end_code:04X}")
            return False

        words = format_fins_words(result.data)
        print_success(f"Read {len(words)} word(s) from {area}{address}")
        for idx, value in enumerate(words):
            print_info(f"  {area}{address + idx} = {value} (0x{value:04X})")
        return True