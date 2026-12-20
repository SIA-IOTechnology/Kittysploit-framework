#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""EtherNet/IP List Identity (UDP/44818)."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from lib.protocols.ics.cip import (
    IDENTITY_ATTRIBUTES,
    build_get_attribute_single,
    build_get_instance_attribute_list_symbol,
    build_read_tag_logix,
    decode_read_tag_values,
    extract_cip_from_enip_response,
    pack_enip_send_rr,
    parse_cip_reply,
    parse_identity_attribute,
    parse_symbol_names_from_browse,
)
from lib.protocols.ics.enip_pycomm3 import browse_tags_pycomm3


LIST_IDENTITY = bytes.fromhex("6300000000000000000000000000000000000000000000")


@dataclass
class EnipDevice:
    host: str
    port: int
    vendor_id: int = 0
    vendor_name: str = ""
    device_type: int = 0
    product_name: str = ""
    serial_number: int = 0
    product_code: int = 0
    revision: str = ""
    state: int = 0
    raw: bytes = b""


VENDOR_NAMES = {
    0x0001: "Rockwell Automation",
    0x002A: "Siemens",
    0x0055: "Schneider Electric",
    0x004C: "ABB",
}


def _vendor_name(vendor_id: int) -> str:
    return VENDOR_NAMES.get(vendor_id, f"vendor-0x{vendor_id:04X}")


def parse_list_identity_response(data: bytes, source_host: str, source_port: int) -> Optional[EnipDevice]:
    if len(data) < 24:
        return None
    command = struct.unpack_from("<H", data, 0)[0]
    if command != 0x0063:
        return None

    offset = 24
    if len(data) < offset + 2:
        return None
    item_count = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if item_count < 1:
        return None

    if len(data) < offset + 2:
        return None
    item_type = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if item_type != 0x000C:
        return None
    if len(data) < offset + 2:
        return None
    item_length = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    item = data[offset : offset + item_length]
    if len(item) < 34:
        return None

    vendor_id = struct.unpack_from("<H", item, 4)[0]
    device_type = struct.unpack_from("<H", item, 6)[0]
    product_code = struct.unpack_from("<H", item, 8)[0]
    major = item[12]
    minor = item[13]
    state = item[14]
    serial_number = struct.unpack_from("<I", item, 15)[0]
    name_len = item[19]
    product_name = item[20 : 20 + name_len].decode("latin-1", errors="replace")

    return EnipDevice(
        host=source_host,
        port=source_port,
        vendor_id=vendor_id,
        vendor_name=_vendor_name(vendor_id),
        device_type=device_type,
        product_name=product_name,
        serial_number=serial_number,
        product_code=product_code,
        revision=f"{major}.{minor}",
        state=state,
        raw=data,
    )


def list_identity(
    host: str,
    port: int = 44818,
    timeout: float = 5.0,
    broadcast: bool = False,
) -> List[EnipDevice]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    devices: List[EnipDevice] = []
    try:
        if broadcast:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            targets = [("<broadcast>", port)]
        else:
            targets = [(host, port)]

        for target in targets:
            sock.sendto(LIST_IDENTITY, target)
            deadline = timeout
            while deadline > 0:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    break
                device = parse_list_identity_response(data, addr[0], addr[1])
                if device:
                    devices.append(device)
                deadline -= 0.2
    finally:
        sock.close()
    return devices


REGISTER_SESSION = struct.pack("<HHII", 0x0065, 0x0004, 0x00000000, 0x00000000)


@dataclass
class EnipCipScanResult:
    host: str
    port: int
    identity: Optional[EnipDevice] = None
    session_registered: bool = False
    cip_reachable: bool = False
    tags: List[str] = field(default_factory=list)
    error: str = ""


class EnipCipClient:
    def __init__(self, host: str, port: int = 44818, timeout: float = 5.0):
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._sock: Optional[socket.socket] = None
        self._session_handle = 0

    @property
    def connected(self) -> bool:
        return self._sock is not None

    @property
    def session_active(self) -> bool:
        return self.connected and self._session_handle != 0

    def connect(self) -> bool:
        self.close()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            return False
        self._sock = sock
        return True

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._session_handle = 0

    def register_session(self) -> bool:
        if not self._sock:
            return False
        self._sock.sendall(REGISTER_SESSION)
        response = self._sock.recv(4096)
        if len(response) < 8 or struct.unpack_from("<H", response, 0)[0] != 0x0065:
            return False
        self._session_handle = struct.unpack_from("<I", response, 4)[0]
        return self._session_handle != 0

    def open_session(self) -> bool:
        """Connect and register an ENIP session, keeping the socket open."""
        if self.session_active:
            return True
        if not self.connect():
            return False
        if not self.register_session():
            self.close()
            return False
        return True

    def _recv_enip(self) -> bytes:
        if not self._sock:
            return b""
        chunks: List[bytes] = []
        try:
            while True:
                part = self._sock.recv(8192)
                if not part:
                    break
                chunks.append(part)
                if len(part) < 8192:
                    break
        except OSError:
            pass
        return b"".join(chunks)

    def send_cip(self, cip_pdu: bytes) -> Optional[Any]:
        """Send an unconnected CIP PDU inside SendRRData. Requires registered session."""
        if not self.session_active:
            return None
        packet = pack_enip_send_rr(self._session_handle, cip_pdu)
        try:
            self._sock.sendall(packet)
            raw = self._recv_enip()
        except OSError:
            return None
        cip_raw = extract_cip_from_enip_response(raw)
        return parse_cip_reply(cip_raw)

    def get_identity_attributes(self) -> Dict[str, str]:
        """Read CIP Identity object (class 0x01 instance 1) — multi-vendor."""
        results: Dict[str, str] = {}
        if not self.open_session():
            return results
        for attr_id, label in IDENTITY_ATTRIBUTES.items():
            reply = self.send_cip(build_get_attribute_single(0x01, 1, attr_id))
            if reply and reply.success:
                results[label] = parse_identity_attribute(attr_id, reply.data)
        return results

    def read_tag_logix(self, tag_name: str, element_count: int = 1) -> Optional[Any]:
        if not self.open_session():
            return None
        return self.send_cip(build_read_tag_logix(tag_name, element_count))

    def browse_tags_native(self, max_tags: int = 48) -> List[str]:
        """Rockwell symbol table browse via CIP service 0x55 (best-effort)."""
        if not self.open_session():
            return []
        collected: List[str] = []
        start = 1
        remaining = max(1, int(max_tags))
        while remaining > 0:
            batch = min(remaining, 24)
            reply = self.send_cip(build_get_instance_attribute_list_symbol(start, batch))
            if not reply or not reply.success:
                break
            names = parse_symbol_names_from_browse(reply.data)
            if not names:
                break
            for name in names:
                if name not in collected:
                    collected.append(name)
            start += batch
            remaining -= batch
            if len(names) < batch:
                break
        return collected[:max_tags]

    def browse_tags(self, max_tags: int = 64, use_pycomm3: bool = True) -> List[str]:
        """Browse controller tags: native CIP first, optional pycomm3 fallback."""
        tags = self.browse_tags_native(max_tags=max_tags)
        if tags:
            return tags
        if use_pycomm3:
            extra = browse_tags_pycomm3(self.host, self.timeout)
            if extra:
                return extra[:max_tags]
        return []

    def scan_cip(self) -> EnipCipScanResult:
        result = EnipCipScanResult(host=self.host, port=self.port)
        devices = list_identity(self.host, self.port, self.timeout)
        if devices:
            result.identity = devices[0]
        if not self.connect():
            result.error = "tcp connection failed"
            return result
        try:
            result.session_registered = self.register_session()
            result.cip_reachable = result.session_registered
            return result
        except OSError as exc:
            result.error = str(exc)
            return result
        finally:
            self.close()


def scan_enip_cip(host: str, port: int = 44818, timeout: float = 5.0) -> EnipCipScanResult:
    return EnipCipClient(host, port, timeout).scan_cip()


def browse_enip_tags(
    host: str,
    port: int = 44818,
    timeout: float = 5.0,
    max_tags: int = 64,
) -> Dict[str, Any]:
    """Read-only CIP browse: identity attributes + tag/symbol names when supported."""
    summary: Dict[str, Any] = {
        "host": host,
        "port": port,
        "tags": [],
        "identity": {},
        "backend": "native",
    }
    client = EnipCipClient(host, port, timeout)
    if not client.open_session():
        devices = list_identity(host, port, timeout)
        if devices:
            dev = devices[0]
            summary["identity"] = {
                "vendor_name": dev.vendor_name,
                "product_name": dev.product_name,
                "revision": dev.revision,
            }
        client.close()
        return summary

    summary["identity"] = client.get_identity_attributes()
    native = client.browse_tags_native(max_tags=max_tags)
    if native:
        summary["tags"] = native
    else:
        extra = browse_tags_pycomm3(host, timeout)
        if extra:
            summary["tags"] = extra[:max_tags]
            summary["backend"] = "pycomm3"
    if not summary["tags"] and summary["identity"].get("product_name"):
        summary["tags"] = [str(summary["identity"]["product_name"])]
    client.close()
    return summary


def enumerate_enip_tags(host: str, port: int = 44818, timeout: float = 5.0) -> List[str]:
    """Backward-compatible tag list for modules and shells."""
    return list(browse_enip_tags(host, port, timeout).get("tags") or [])
