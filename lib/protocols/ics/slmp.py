#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Passive MC Protocol 3E (SLMP) dissection."""

from __future__ import annotations


def parse_slmp(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    sub = payload[0:2]
    if sub not in {b"\x50\x00", b"\xd0\x00"}:
        return None

    is_response = sub == b"\xd0\x00"
    end_code = None
    if len(payload) >= 11:
        end_code = int.from_bytes(payload[9:11], "little")

    command = None
    if len(payload) >= 15 and not is_response:
        command = int.from_bytes(payload[13:15], "little")

    is_read = command == 0x0401
    is_write = command in {0x1401, 0x1402}

    return {
        "subheader": sub.hex(),
        "is_response": is_response,
        "is_request": not is_response,
        "is_read": is_read,
        "is_write": is_write,
        "end_code": end_code,
        "command": command,
        "protocol": "slmp",
    }