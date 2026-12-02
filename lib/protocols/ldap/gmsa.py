#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Decode msDS-ManagedPassword blobs (gMSA)."""

from __future__ import annotations

import struct
from typing import Dict, Optional, Tuple


class GmsaPasswordDecoder:
    """Parse MS-ADTS CurrentPassword / PreviousPassword from msDS-ManagedPassword."""

    def decode_managed_password(self, blob: bytes) -> Dict[str, str]:
        if not blob or len(blob) < 4:
            return {"error": "blob too short"}
        # Version (2 bytes) + Reserved (2 bytes) per MS-ADTS
        version = struct.unpack_from("<H", blob, 0)[0]
        if version not in (1, 2):
            return {"version": str(version), "error": "unsupported version"}
        try:
            # Offsets after header: current password length/offset fields
            cur_len = struct.unpack_from("<H", blob, 4)[0]
            cur_off = struct.unpack_from("<H", blob, 6)[0]
            prev_len = struct.unpack_from("<H", blob, 8)[0]
            prev_off = struct.unpack_from("<H", blob, 10)[0]
            current = blob[cur_off : cur_off + cur_len]
            previous = blob[prev_off : prev_off + prev_len] if prev_len else b""
        except Exception as exc:
            return {"version": str(version), "error": str(exc)}

        out: Dict[str, str] = {"version": str(version)}
        nt_current = self._nt_hash_from_blob(current)
        if nt_current:
            out["nt_hash_current"] = nt_current
        nt_prev = self._nt_hash_from_blob(previous)
        if nt_prev:
            out["nt_hash_previous"] = nt_prev
        return out

    def _nt_hash_from_blob(self, password_blob: bytes) -> Optional[str]:
        if not password_blob or len(password_blob) < 32:
            return None
        # Last 16 bytes of 32-byte structure often carry NT hash in gMSA pwd blob
        tail = password_blob[-16:]
        if tail == b"\x00" * 16:
            return None
        return tail.hex()