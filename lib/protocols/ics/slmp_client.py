#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Mitsubishi MC Protocol 3E (SLMP) TCP client — read-only assessment helpers."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional

SLMP_DEFAULT_PORT = 5007
SLMP_ALT_PORT = 5000

# MC Protocol device codes (binary 3E).
DEVICE_CODES: Dict[str, int] = {
    "D": 0xA8,
    "M": 0x90,
    "L": 0x92,
    "F": 0x93,
    "V": 0x94,
    "X": 0x9C,
    "Y": 0x9D,
    "B": 0xA0,
    "W": 0xB4,
    "R": 0xAF,
    "ZR": 0xB0,
}

SUBHEADER_REQUEST = b"\x50\x00"
SUBHEADER_RESPONSE = b"\xd0\x00"
ACCESS_ROUTE = bytes([0x00, 0xFF, 0xFF, 0x03, 0x00])
MONITORING_TIMER = b"\x10\x00"
CMD_BATCH_READ_WORDS = b"\x01\x04\x00\x00"


@dataclass
class SlmpResponse:
    host: str
    port: int
    success: bool
    end_code: int = 0
    raw: bytes = b""
    data: bytes = b""
    error: str = ""


@dataclass
class SlmpIdentifyResult:
    host: str
    port: int = SLMP_DEFAULT_PORT
    reachable: bool = False
    sample: Optional[SlmpResponse] = None
    error: str = ""


class SlmpClient:
    """MELSEC MC Protocol 3E frame client (TCP)."""

    def __init__(self, host: str, port: int = SLMP_DEFAULT_PORT, timeout: float = 5.0):
        self.host = str(host).strip()
        self.port = int(port)
        self.timeout = float(timeout)
        self._sock: Optional[socket.socket] = None

    @property
    def connected(self) -> bool:
        return self._sock is not None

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

    def _recv(self) -> bytes:
        if not self._sock:
            return b""
        chunks: List[bytes] = []
        try:
            while True:
                part = self._sock.recv(4096)
                if not part:
                    break
                chunks.append(part)
                if len(part) < 4096:
                    break
        except socket.timeout:
            pass
        return b"".join(chunks)

    def _build_read_words(self, device_code: int, address: int, points: int) -> bytes:
        address &= 0xFFFFFF
        points = max(1, min(int(points), 64))
        request_data = (
            CMD_BATCH_READ_WORDS
            + bytes([device_code & 0xFF])
            + struct.pack("<I", address)[:3]
            + struct.pack("<H", points)
        )
        body = MONITORING_TIMER + request_data
        length = struct.pack("<H", len(body))
        return SUBHEADER_REQUEST + ACCESS_ROUTE + length + body

    def _parse_response(self, raw: bytes) -> SlmpResponse:
        result = SlmpResponse(host=self.host, port=self.port, success=False, raw=raw)
        if len(raw) < 11:
            result.error = "response too short"
            return result
        if raw[0:2] not in {SUBHEADER_REQUEST, SUBHEADER_RESPONSE}:
            result.error = "invalid SLMP subheader"
            return result
        end_code = struct.unpack_from("<H", raw, 9)[0]
        result.end_code = end_code
        result.data = raw[11:]
        result.success = end_code == 0x0000
        if not result.success:
            result.error = f"slmp end code 0x{end_code:04X}"
        return result

    def read_device_words(self, device: str, address: int, points: int = 1) -> SlmpResponse:
        dev = str(device).upper().strip()
        code = DEVICE_CODES.get(dev)
        if code is None:
            return SlmpResponse(
                host=self.host,
                port=self.port,
                success=False,
                error=f"unknown device type {device!r}",
            )
        packet = self._build_read_words(code, int(address), int(points))
        if not self._sock:
            return SlmpResponse(host=self.host, port=self.port, success=False, error="not connected")
        try:
            self._sock.sendall(packet)
            raw = self._recv()
            return self._parse_response(raw)
        except OSError as exc:
            return SlmpResponse(host=self.host, port=self.port, success=False, error=str(exc))


def format_slmp_words(data: bytes) -> List[int]:
    words: List[int] = []
    for offset in range(0, len(data) - 1, 2):
        words.append(struct.unpack_from("<H", data, offset)[0])
    return words


def describe_slmp_end_code(code: int) -> str:
    known = {
        0x0000: "normal completion",
        0xC051: "device outside range",
        0xC056: "device code abnormal",
        0xC059: "command cannot be executed",
    }
    return known.get(code, f"0x{code:04X}")


def identify_slmp_device(host: str, timeout: float = 5.0, ports: List[int] | None = None) -> SlmpIdentifyResult:
    result = SlmpIdentifyResult(host=host)
    candidates = ports or [SLMP_DEFAULT_PORT, SLMP_ALT_PORT]
    last_error = ""

    for port in candidates:
        client = SlmpClient(host, port, timeout)
        if not client.connect():
            last_error = f"tcp {port} closed"
            continue
        sample = client.read_device_words("D", 0, 4)
        client.close()
        if sample.raw and len(sample.raw) >= 11:
            result.reachable = True
            result.port = port
            result.sample = sample
            return result
        last_error = sample.error or "no slmp response"

    result.error = last_error or "connection failed"
    return result