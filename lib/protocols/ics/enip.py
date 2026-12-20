#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Passive EtherNet/IP dissection (TCP/UDP encapsulation, no active probing)."""

from __future__ import annotations

import struct

_ENIP_COMMANDS = {
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnregisterSession",
    0x006F: "SendRRData",
    0x0070: "SendUnitData",
}

# CIP services that commonly mutate controller state (partial list).
_CIP_WRITE_SERVICES = frozenset(
    {
        0x0E,
        0x0F,
        0x10,
        0x4D,
        0x4E,
        0x53,
        0x54,
    }
)


def _enip_status_ok(payload: bytes) -> bool:
    if len(payload) < 8:
        return True
    status = struct.unpack_from("<I", payload, 8)[0]
    return status == 0


def parse_enip(payload: bytes) -> dict | None:
    """
    Parse an EtherNet/IP encapsulation header from raw TCP or UDP payload.

    Returns None when the payload does not look like ENIP.
    """
    if len(payload) < 24:
        return None

    command = struct.unpack_from("<H", payload, 0)[0]
    if command not in _ENIP_COMMANDS:
        return None

    length = struct.unpack_from("<H", payload, 2)[0]
    if length > 65511:
        return None
    if len(payload) < 24 + length and command not in {0x0063}:
        # List Identity UDP responses vary in size; allow shorter buffers.
        if len(payload) < 24:
            return None

    is_discovery = command in {0x0063, 0x0064}
    is_session_control = command in {0x0065, 0x0066}
    is_data = command in {0x006F, 0x0070}
    is_write = False

    if is_data and _enip_status_ok(payload):
        cip_region = payload[24:]
        for offset in range(0, min(len(cip_region), 96)):
            if cip_region[offset] in _CIP_WRITE_SERVICES:
                is_write = True
                break

    return {
        "command": command,
        "command_name": _ENIP_COMMANDS[command],
        "length": length,
        "is_discovery": is_discovery,
        "is_session_control": is_session_control,
        "is_request": is_data or is_session_control,
        "is_write": is_write,
        "protocol": "enip",
    }