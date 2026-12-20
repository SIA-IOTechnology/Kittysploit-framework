#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""CIP message helpers (pure Python, multi-platform)."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple


def path_logical_class_instance(class_id: int, instance: int, attribute: int | None = None) -> bytes:
    segments = bytes([0x20, class_id & 0xFF, 0x24, instance & 0xFF])
    if attribute is not None:
        segments += bytes([0x30, attribute & 0xFF])
    return segments


def path_ansi_symbol(tag_name: str) -> bytes:
    encoded = tag_name.encode("latin-1", errors="replace")
    if len(encoded) > 255:
        encoded = encoded[:255]
    segment = bytes([0x91, len(encoded)]) + encoded
    if len(segment) % 2:
        segment += b"\x00"
    return segment


def path_size_words(path: bytes) -> int:
    return len(path) // 2


def build_get_attribute_single(class_id: int, instance: int, attribute: int) -> bytes:
    path = path_logical_class_instance(class_id, instance, attribute)
    return bytes([0x0E, path_size_words(path)]) + path


def build_read_tag_logix(tag_name: str, element_count: int = 1) -> bytes:
    path = path_ansi_symbol(tag_name)
    count = max(1, min(int(element_count), 2000))
    return bytes([0x4C, path_size_words(path)]) + path + struct.pack("<H", count)


def build_get_instance_attribute_list_symbol(start_instance: int, instance_count: int) -> bytes:
    """Rockwell Symbol object (class 0x6B) instance attribute list (service 0x55)."""
    path = path_logical_class_instance(0x6B, 1)
    attr_ids = struct.pack("<HH", 2, 0)
    return (
        bytes([0x55, path_size_words(path)])
        + path
        + attr_ids
        + struct.pack("<HH", int(start_instance) & 0xFFFF, int(instance_count) & 0xFFFF)
    )


def build_send_rr_data_payload(cip_pdu: bytes, timeout: int = 10) -> bytes:
    """ENIP SendRRData command data (after 24-byte ENIP header)."""
    items = struct.pack("<IH", 0, int(timeout))
    items += struct.pack("<H", 2)
    items += struct.pack("<HH", 0x0000, 0)
    items += struct.pack("<HH", 0x00B2, len(cip_pdu)) + cip_pdu
    return items


def pack_enip_send_rr(session_handle: int, cip_pdu: bytes, timeout: int = 10) -> bytes:
    data = build_send_rr_data_payload(cip_pdu, timeout=timeout)
    length = 4 + 4 + 8 + 4 + len(data)
    header = struct.pack("<HHI", 0x006F, length, session_handle & 0xFFFFFFFF)
    header += b"\x00" * 16
    return header + data


def extract_cip_from_enip_response(packet: bytes) -> bytes:
    if len(packet) < 24:
        return b""
    offset = 24 + 4 + 2
    if len(packet) < offset + 2:
        return b""
    item_count = struct.unpack_from("<H", packet, offset)[0]
    offset += 2
    for _ in range(item_count):
        if len(packet) < offset + 4:
            break
        item_type, item_len = struct.unpack_from("<HH", packet, offset)
        offset += 4
        chunk = packet[offset : offset + item_len]
        offset += item_len
        if item_type == 0x00B2 and chunk:
            return chunk
    return b""


@dataclass
class CipReply:
    service: int
    status: int
    data: bytes
    raw: bytes

    @property
    def success(self) -> bool:
        return self.status == 0


def parse_cip_reply(cip: bytes) -> Optional[CipReply]:
    if len(cip) < 2:
        return None
    service = cip[0]
    status = cip[2] if len(cip) > 2 else 0xFF
    add_len = cip[3] if len(cip) > 3 else 0
    data_start = 4 + int(add_len) * 2
    data = cip[data_start:] if len(cip) > data_start else b""
    return CipReply(service=service, status=status, data=data, raw=cip)


IDENTITY_ATTRIBUTES = {
    1: "vendor_id",
    2: "device_type",
    3: "product_code",
    4: "revision",
    7: "product_name",
    8: "serial_number",
}


def parse_identity_attribute(attribute: int, data: bytes) -> str:
    if attribute == 7 and len(data) >= 1:
        length = data[0]
        return data[1 : 1 + length].decode("latin-1", errors="replace")
    if attribute in {1, 2, 3} and len(data) >= 2:
        return str(struct.unpack_from("<H", data, 0)[0])
    if attribute == 4 and len(data) >= 2:
        major, minor = data[0], data[1]
        return f"{major}.{minor}"
    if attribute == 8 and len(data) >= 4:
        return str(struct.unpack_from("<I", data, 0)[0])
    return data.hex() if data else ""


def parse_symbol_names_from_browse(data: bytes) -> List[str]:
    """Heuristic extraction of tag/symbol names from Get Instance Attribute List data."""
    names: List[str] = []
    for match in re.finditer(rb"[\x20-\x7e]{2,64}", data):
        text = match.group(0).decode("ascii", errors="ignore")
        if ":" in text or text.isidentifier() or (text and text[0].isalpha()):
            if text not in names:
                names.append(text)
    return names


def decode_read_tag_values(data: bytes) -> List[Tuple[int, int]]:
    """Return list of (cip_type, value) best-effort for Read Tag data."""
    if len(data) < 4:
        return []
    count = struct.unpack_from("<H", data, 0)[0]
    offset = 2
    values: List[Tuple[int, int]] = []
    for _ in range(count):
        if len(data) < offset + 4:
            break
        dtype = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        if dtype in {0x00C4, 0x00C3} and len(data) >= offset + 4:
            val = struct.unpack_from("<i", data, offset)[0]
            offset += 4
            values.append((dtype, val))
        elif len(data) >= offset + 2:
            val = struct.unpack_from("<h", data, offset)[0]
            offset += 2
            values.append((dtype, val))
        else:
            break
    return values