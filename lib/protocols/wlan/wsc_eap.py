#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""EAP-Expanded WFA Simple Config framing (Broadcom WPS enrollee path)."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Iterable

from lib.protocols.wlan.eapol_const import LLC_SNAP_EAPOL
from lib.protocols.wlan.mac import mac_header, str_to_mac
from lib.protocols.wlan.mgmt import build_association_request, build_open_auth_request
from lib.protocols.wlan.radiotap import strip_monitor_header
from lib.protocols.wlan.wps import WPS_OUI, WPS_BEACON_TYPE

EAP_CODE_REQUEST = 1
EAP_CODE_RESPONSE = 2
EAP_TYPE_IDENTITY = 1
EAP_TYPE_EXPANDED = 254

WFA_VENDOR_ID = b"\x00\x37\x2A"
WFA_VENDOR_TYPE = struct.pack(">I", 1)

WSC_START = 0x01
WSC_MSG = 0x04
WSC_FRAG_ACK = 0x06

WPS_FLAG_MF = 0x01
WPS_FLAG_LF = 0x02

WPS_ATTR_VERSION = 0x104A
WPS_ATTR_MSG_TYPE = 0x1022
WPS_ATTR_UUID_E = 0x1047
WPS_ATTR_MAC_ADDR = 0x1020
WPS_ATTR_ENROLLEE_NONCE = 0x101A
WPS_ATTR_PUBLIC_KEY = 0x1032

IDENTITY_ENROLLEE = b"WFA-SimpleConfig-Enrollee-1-0"


@dataclass
class ParsedEapFrame:
    code: int
    eap_id: int
    length: int
    eap_type: int | None
    wsc_opcode: int | None
    raw: bytes


def build_wps_tlv(attr_type: int, value: bytes) -> bytes:
    return struct.pack(">HH", attr_type, len(value)) + value


def build_wps_enrollee_ie(extra_tlvs: Iterable[bytes] = ()) -> bytes:
    """Vendor IE body (OUI 00:50:f2:04) for probe/association."""
    inner = b"".join(extra_tlvs)
    if not inner:
        inner = (
            build_wps_tlv(WPS_ATTR_VERSION, b"\x10")
            + build_wps_tlv(0x1008, struct.pack(">H", 0x008C))
            + build_wps_tlv(0x100E, struct.pack(">H", 0x0000))
            + build_wps_tlv(0x103C, b"\x01")
            + build_wps_tlv(0x1049, b"\x00\x06\x00\x37\x2A\x00\x01\x20")
        )
    return WPS_OUI + bytes([WPS_BEACON_TYPE]) + inner


def build_eap_wsc_fragment(
    identifier: int,
    opcode: int,
    flags: int,
    payload: bytes,
    *,
    declared_length: int | None = None,
) -> bytes:
    wsc = WFA_VENDOR_ID + WFA_VENDOR_TYPE + bytes([opcode, flags])
    if flags & WPS_FLAG_LF and declared_length is not None:
        wsc += struct.pack(">H", declared_length)
    wsc += payload
    eap_len = 5 + len(wsc)
    eap = struct.pack(">BBH", EAP_CODE_RESPONSE, identifier, eap_len)
    eap += bytes([EAP_TYPE_EXPANDED])
    eap += wsc
    return eap


def build_eapol_eap_packet(eap_data: bytes) -> bytes:
    return bytes([1, 0]) + struct.pack(">H", len(eap_data)) + eap_data


def build_eapol_start_packet() -> bytes:
    return LLC_SNAP_EAPOL + struct.pack(">BBH", 1, 1, 0)


def build_eap_identity_response(identifier: int, identity: bytes = IDENTITY_ENROLLEE) -> bytes:
    body_len = 5 + len(identity)
    eap = struct.pack(">BBH", EAP_CODE_RESPONSE, identifier, body_len)
    eap += bytes([EAP_TYPE_IDENTITY]) + identity
    return eap


def _data_mac_header(bssid: str, sta: str, *, to_ds: bool) -> bytes:
    bssid_b = str_to_mac(bssid)
    sta_b = str_to_mac(sta)
    if to_ds:
        fc = bytes([0x08, 0x01])
        return mac_header(fc, bssid_b, sta_b, bssid_b)
    fc = bytes([0x08, 0x02])
    return mac_header(fc, sta_b, bssid_b, bssid_b)


def build_wsc_data_frame(bssid: str, sta: str, eap_data: bytes, *, to_ds: bool = True) -> bytes:
    return _data_mac_header(bssid, sta, to_ds=to_ds) + LLC_SNAP_EAPOL + build_eapol_eap_packet(eap_data)


def build_dot11_eapol_payload(bssid: str, sta: str, eapol_packet: bytes, *, to_ds: bool = True) -> bytes:
    """802.11 data frame carrying a full LLC/EAPOL blob (e.g. EAPOL-Start)."""
    return _data_mac_header(bssid, sta, to_ds=to_ds) + eapol_packet


def build_wps_assoc_request(bssid: str, sta: str, ssid: str) -> bytes:
    wps_ie = build_wps_enrollee_ie()
    from lib.protocols.wlan.ie import ext_supported_rates_ie, ssid_ie, supported_rates_ie

    bssid_b = str_to_mac(bssid)
    sta_b = str_to_mac(sta)
    fc = bytes([0x00, 0x00])
    hdr = mac_header(fc, bssid_b, sta_b, bssid_b)
    body = (
        (0x0431).to_bytes(2, "little")
        + (3).to_bytes(2, "little")
        + ssid_ie(ssid)
        + supported_rates_ie()
        + ext_supported_rates_ie()
        + bytes([221, len(wps_ie)]) + wps_ie
    )
    return hdr + body


def build_wsc_m1_check_payload(size: int, sta_mac: str) -> bytes:
    payload = b""
    payload += build_wps_tlv(WPS_ATTR_VERSION, b"\x20")
    payload += build_wps_tlv(WPS_ATTR_MSG_TYPE, b"\x04")
    payload += build_wps_tlv(WPS_ATTR_UUID_E, os.urandom(16))
    mac_bytes = str_to_mac(sta_mac)
    payload += build_wps_tlv(WPS_ATTR_MAC_ADDR, mac_bytes)
    payload += build_wps_tlv(WPS_ATTR_ENROLLEE_NONCE, os.urandom(16))
    remaining = size - len(payload) - 4
    if remaining > 0:
        payload += build_wps_tlv(WPS_ATTR_PUBLIC_KEY, b"\x41" * remaining)
    return payload


def _eap_from_eapol_blob(blob: bytes) -> ParsedEapFrame | None:
    if len(blob) < 4:
        return None
    eapol_ver, eapol_type, eapol_len = struct.unpack(">BBH", blob[:4])
    if eapol_type != 0:
        return None
    eap = blob[4 : 4 + min(eapol_len, len(blob) - 4)]
    if len(eap) < 4:
        return None
    code, eid, elen = struct.unpack(">BBH", eap[:4])
    eap_type = eap[4] if len(eap) > 4 else None
    wsc_opcode = None
    if eap_type == EAP_TYPE_EXPANDED and len(eap) >= 13:
        wsc_opcode = eap[12]
    return ParsedEapFrame(
        code=code,
        eap_id=eid,
        length=elen,
        eap_type=eap_type,
        wsc_opcode=wsc_opcode,
        raw=eap,
    )


def parse_eap_from_frame(frame: bytes) -> ParsedEapFrame | None:
    frame = strip_monitor_header(frame)
    idx = frame.find(LLC_SNAP_EAPOL)
    if idx < 0:
        return None
    return _eap_from_eapol_blob(frame[idx + len(LLC_SNAP_EAPOL) :])


def parse_auth_status(frame: bytes) -> int | None:
    frame = strip_monitor_header(frame)
    if len(frame) < 30:
        return None
    subtype = (frame[0] & 0xF0) >> 4
    ftype = (frame[0] & 0x0C) >> 2
    if ftype != 0 or subtype != 11:
        return None
    return struct.unpack("<H", frame[28:30])[0]


def parse_assoc_status(frame: bytes) -> int | None:
    frame = strip_monitor_header(frame)
    if len(frame) < 28:
        return None
    subtype = (frame[0] & 0xF0) >> 4
    ftype = (frame[0] & 0x0C) >> 2
    if ftype != 0 or subtype != 1:
        return None
    return struct.unpack("<H", frame[26:28])[0]


def frame_addr1(frame: bytes) -> str | None:
    frame = strip_monitor_header(frame)
    if len(frame) < 10:
        return None
    from lib.protocols.wlan.mac import mac_to_str

    return mac_to_str(frame[4:10])


def frame_addr2(frame: bytes) -> str | None:
    frame = strip_monitor_header(frame)
    if len(frame) < 16:
        return None
    from lib.protocols.wlan.mac import mac_to_str

    return mac_to_str(frame[10:16])


__all__ = [
    "ParsedEapFrame",
    "build_eap_wsc_fragment",
    "build_eapol_start_packet",
    "build_wsc_data_frame",
    "build_wps_assoc_request",
    "build_wsc_m1_check_payload",
    "parse_eap_from_frame",
    "build_open_auth_request",
    "build_association_request",
    "WSC_FRAG_ACK",
    "WSC_MSG",
    "WSC_START",
]