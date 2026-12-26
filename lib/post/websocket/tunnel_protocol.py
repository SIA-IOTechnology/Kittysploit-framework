#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Operator-side helpers for ~KS~ SOCKS tunnels over WebSocket reverse sessions."""

from __future__ import annotations

import struct
from typing import Optional, Tuple

SOCKS_OPEN_PREFIX = "SOCKS_OPEN|"
SOCKS_FAIL_PREFIX = "SOCKS_FAIL|"
KS_TUNNEL_MAGIC = b"KS"
RID_LEN = 8


def socks_open_command(rid: str, host: str, port: int) -> str:
    rid = normalize_rid(rid)
    return f"~KS~socks|open|{rid}|{host}|{int(port)}"


def socks_close_command(rid: str) -> str:
    rid = normalize_rid(rid)
    return f"~KS~socks|close|{rid}"


def normalize_rid(rid: str) -> str:
    text = str(rid or "").strip().lower()
    if len(text) > RID_LEN:
        text = text[:RID_LEN]
    return text.ljust(RID_LEN, "0")


def encode_tunnel_frame(rid: str, payload: bytes) -> bytes:
    rid_bytes = normalize_rid(rid).encode("ascii", errors="replace")
    return KS_TUNNEL_MAGIC + rid_bytes + (payload or b"")


def decode_tunnel_frame(data: bytes) -> Optional[Tuple[str, bytes]]:
    if len(data) < 2 + RID_LEN:
        return None
    if data[:2] != KS_TUNNEL_MAGIC:
        return None
    rid = data[2 : 2 + RID_LEN].decode("ascii", errors="replace").strip("\x00 ").lower()
    return rid, data[2 + RID_LEN :]


def parse_socks_control_line(line: str) -> Optional[dict]:
    text = str(line or "").strip()
    if text.startswith(SOCKS_OPEN_PREFIX):
        parts = text.split("|", 2)
        if len(parts) >= 2:
            return {"kind": "open", "rid": parts[1].strip()}
    if text.startswith(SOCKS_FAIL_PREFIX):
        parts = text.split("|", 3)
        if len(parts) >= 2:
            reason = parts[2] if len(parts) > 2 else "failed"
            return {"kind": "fail", "rid": parts[1].strip(), "reason": reason}
    return None