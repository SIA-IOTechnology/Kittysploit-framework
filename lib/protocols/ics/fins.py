#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Passive FINS dissection (Omron UDP/TCP payloads)."""

from __future__ import annotations


def parse_fins(payload: bytes, *, tcp_unwrapped: bool = False) -> dict | None:
    """
    Parse a FINS command/response frame.

    When ``tcp_unwrapped`` is False and payload starts with FINS TCP magic, only
    the inner FINS PDU is interpreted if present.
    """
    data = payload
    if not tcp_unwrapped and len(payload) >= 16 and payload[:4] == b"FINS":
        data = payload[16:]

    if len(data) < 12:
        return None

    icf = data[0]
    if icf not in {0x80, 0xC0}:
        return None

    mrc = data[10]
    src = data[11]
    is_command = bool(icf & 0x80) and not (icf & 0x40)
    is_response = bool(icf & 0x40)
    is_write = mrc == 0x01 and src == 0x02
    is_memory_read = mrc == 0x01 and src == 0x01

    end_code = None
    if is_response and len(data) >= 14:
        end_code = int.from_bytes(data[12:14], "big")

    return {
        "icf": icf,
        "mrc": mrc,
        "src": src,
        "is_command": is_command,
        "is_response": is_response,
        "is_request": is_command,
        "is_write": is_write,
        "is_memory_read": is_memory_read,
        "end_code": end_code,
        "protocol": "fins",
    }