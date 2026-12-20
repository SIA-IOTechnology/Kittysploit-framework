#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Omron FINS client — UDP/TCP port 9600, read-only recon helpers."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional

FINS_DEFAULT_PORT = 9600

MEMORY_AREA_CODES = {
    "DM": 0x82,
    "CIO": 0xB0,
    "WR": 0xB1,
    "HR": 0xB2,
    "AR": 0xB3,
}


@dataclass
class FinsResponse:
    host: str
    port: int
    transport: str
    success: bool
    end_code: int = 0
    raw: bytes = b""
    data: bytes = b""
    error: str = ""


@dataclass
class FinsIdentifyResult:
    host: str
    port: int
    reachable: bool = False
    transport: str = ""
    dest_node: int = 0
    controller_status: Optional[FinsResponse] = None
    dm_sample: Optional[FinsResponse] = None
    error: str = ""


class FinsClient:
    """Minimal FINS/UDP and FINS/TCP client for assessment workflows."""

    def __init__(
        self,
        host: str,
        port: int = FINS_DEFAULT_PORT,
        timeout: float = 5.0,
        *,
        dest_node: int | None = None,
        source_node: int = 0x02,
        transport: str = "auto",
    ):
        self.host = str(host).strip()
        self.port = int(port)
        self.timeout = float(timeout)
        self.dest_node = int(dest_node) if dest_node is not None else _node_from_ip(self.host)
        self.source_node = int(source_node) & 0xFF
        self.transport = str(transport or "auto").lower()
        self._sock: Optional[socket.socket] = None
        self._mode = ""
        self._sid = 0

    @property
    def connected(self) -> bool:
        return self._sock is not None

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._mode = ""

    def connect(self, transport: str | None = None) -> bool:
        self.close()
        mode = (transport or self.transport or "auto").lower()
        if mode == "auto":
            if self._connect_udp():
                return True
            return self._connect_tcp()
        if mode == "udp":
            return self._connect_udp()
        return self._connect_tcp()

    def _connect_udp(self) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            return False
        self._sock = sock
        self._mode = "udp"
        return True

    def _connect_tcp(self) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            return False
        self._sock = sock
        self._mode = "tcp"
        return True

    def _next_sid(self) -> int:
        self._sid = (self._sid + 1) & 0xFF
        if self._sid == 0:
            self._sid = 1
        return self._sid

    def _build_fins_frame(self, mrc: int, src: int, payload: bytes = b"") -> bytes:
        sid = self._next_sid()
        return bytes(
            [
                0x80,
                0x00,
                0x02,
                0x00,
                self.dest_node & 0xFF,
                0x00,
                0x00,
                self.source_node & 0xFF,
                0x00,
                sid,
                mrc & 0xFF,
                src & 0xFF,
            ]
        ) + payload

    def _wrap_tcp(self, fins_frame: bytes) -> bytes:
        body_len = len(fins_frame) + 8
        return b"FINS" + struct.pack(">I", body_len) + struct.pack(">II", 0, 0) + fins_frame

    def _send_receive(self, fins_frame: bytes) -> bytes:
        if not self._sock:
            raise RuntimeError("Not connected")
        if self._mode == "tcp":
            packet = self._wrap_tcp(fins_frame)
        else:
            packet = fins_frame
        self._sock.sendall(packet)
        return self._recv()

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
        data = b"".join(chunks)
        if self._mode == "tcp" and data.startswith(b"FINS") and len(data) >= 16:
            return data[16:]
        return data

    def _parse_response(self, raw: bytes, transport: str) -> FinsResponse:
        result = FinsResponse(
            host=self.host,
            port=self.port,
            transport=transport,
            success=False,
            raw=raw,
        )
        if len(raw) < 14:
            result.error = "response too short"
            return result
        icf = raw[0]
        if not (icf & 0x80):
            result.error = "not a FINS response"
            return result
        end_code = struct.unpack_from(">H", raw, 12)[0]
        result.end_code = end_code
        result.data = raw[14:]
        result.success = end_code == 0x0000
        if not result.success:
            result.error = f"fins end code 0x{end_code:04X}"
        return result

    def read_controller_status(self) -> FinsResponse:
        frame = self._build_fins_frame(0x06, 0x01)
        try:
            raw = self._send_receive(frame)
            return self._parse_response(raw, self._mode or "unknown")
        except OSError as exc:
            return FinsResponse(
                host=self.host,
                port=self.port,
                transport=self._mode or "unknown",
                success=False,
                error=str(exc),
            )

    def read_memory_area(self, area: str, word_address: int, count: int = 1) -> FinsResponse:
        code = MEMORY_AREA_CODES.get(str(area).upper())
        if code is None:
            return FinsResponse(
                host=self.host,
                port=self.port,
                transport=self._mode or "unknown",
                success=False,
                error=f"unknown memory area {area!r}",
            )
        word_address = int(word_address) & 0xFFFFFF
        count = max(1, min(int(count), 64))
        payload = bytes(
            [
                code,
                (word_address >> 16) & 0xFF,
                (word_address >> 8) & 0xFF,
                word_address & 0xFF,
                0x00,
            ]
        ) + struct.pack(">H", count)
        frame = self._build_fins_frame(0x01, 0x01, payload)
        try:
            raw = self._send_receive(frame)
            parsed = self._parse_response(raw, self._mode or "unknown")
            if parsed.success and parsed.data:
                parsed.data = _decode_memory_words(parsed.data)
            return parsed
        except OSError as exc:
            return FinsResponse(
                host=self.host,
                port=self.port,
                transport=self._mode or "unknown",
                success=False,
                error=str(exc),
            )


def _node_from_ip(host: str) -> int:
    try:
        last = int(host.rsplit(".", 1)[-1])
        if 0 < last < 255:
            return last
    except (TypeError, ValueError):
        pass
    return 0x01


def _decode_memory_words(data: bytes) -> bytes:
    """Return raw bytes unchanged; callers format as word list."""
    return data


def format_fins_words(data: bytes) -> List[int]:
    words: List[int] = []
    for offset in range(0, len(data) - 1, 2):
        words.append(struct.unpack_from(">H", data, offset)[0])
    return words


def describe_controller_status(data: bytes) -> str:
    if len(data) < 4:
        return "status bytes=" + data.hex()
    # Omron CP/CJ: model bytes and mode in first bytes of payload (layout varies by CPU).
    mode = data[0] if data else 0
    mode_names = {0x00: "PROGRAM", 0x01: "DEBUG", 0x02: "MONITOR", 0x04: "RUN"}
    model = data[1:8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    mode_label = mode_names.get(mode, f"mode=0x{mode:02X}")
    if model:
        return f"{model} ({mode_label})"
    return mode_label + " raw=" + data[:16].hex()


def identify_fins_device(
    host: str,
    port: int = FINS_DEFAULT_PORT,
    timeout: float = 5.0,
    dest_node: int | None = None,
) -> FinsIdentifyResult:
    result = FinsIdentifyResult(host=host, port=int(port), dest_node=_node_from_ip(host))
    if dest_node is not None:
        result.dest_node = int(dest_node) & 0xFF

    client = FinsClient(host, port, timeout, dest_node=result.dest_node)
    if not client.connect():
        result.error = "udp/tcp connection failed"
        return result

    result.reachable = True
    result.transport = client._mode
    status = client.read_controller_status()
    result.controller_status = status
    if status.raw and len(status.raw) >= 14:
        result.dm_sample = client.read_memory_area("DM", 0, 4)
        client.close()
        return result

    # Retry alternate destination node (common on misconfigured scans).
    for alt in (0x00, result.dest_node, 0x01, 0xFE):
        if alt == result.dest_node:
            continue
        client.dest_node = alt
        client._sid = 0
        status = client.read_controller_status()
        if status.success or (status.raw and len(status.raw) >= 14):
            result.dest_node = alt
            result.controller_status = status
            result.dm_sample = client.read_memory_area("DM", 0, 4)
            break

    client.close()
    if not result.controller_status or not result.controller_status.raw:
        result.error = result.controller_status.error if result.controller_status else "no fins response"
    return result