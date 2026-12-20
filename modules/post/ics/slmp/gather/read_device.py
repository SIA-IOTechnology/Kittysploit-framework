#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.ics.ics_session_mixin import SlmpSessionMixin
from lib.protocols.ics.slmp_client import describe_slmp_end_code, format_slmp_words


class Module(Post, SlmpSessionMixin):
    __info__ = {
        "name": "SLMP device memory read",
        "description": "Batch-read MELSEC device memory (D/M/W/…) via MC Protocol 3E session",
        "author": "KittySploit Team",
        "session_type": SessionType.SLMP,
        "tags": ["ics", "slmp", "mitsubishi", "gather", "memory"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
        },
    }

    device = OptString("D", "Device type: D, M, W, X, Y, R, ZR, …", True)
    address = OptInteger(0, "Head device number", True)
    count = OptInteger(8, "Number of words", True)

    def check(self):
        if not str(self.session_id or "").strip():
            print_error("Valid SLMP session required")
            return False
        return True

    def run(self):
        try:
            client = self.get_slmp_client()
        except RuntimeError as exc:
            print_error(str(exc))
            return False

        device = str(self.device or "D").upper()
        address = int(self.address or 0)
        count = int(self.count or 1)
        result = client.read_device_words(device, address, count)
        if not result.success:
            print_error(result.error or describe_slmp_end_code(result.end_code))
            return False

        words = format_slmp_words(result.data)
        print_success(f"Read {len(words)} word(s) from {device}{address}")
        for idx, value in enumerate(words):
            print_info(f"  {device}{address + idx} = {value} (0x{value:04X})")
        return True