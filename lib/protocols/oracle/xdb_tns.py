#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Oracle XML DB over TNS (HTTP presentation)."""
from __future__ import annotations
import socket
import struct
from typing import Callable, Optional

XDB_AUTH_PROBE_RECOVERY_MARKER = b"Not a recovery appliance servlet."

ORACLE_XDB_NA_PKT = bytes.fromhex(
    "00000096062000000000deadbeef008c0000000000040000040003000000000004"
    "0005171a30000008000100000513d9605f8a00120001deadbeef00030000000400"
    "04000100010002000100030000000000040005171a300000020003e0e100020006"
    "fcff000200020000000000040005171a3000000400010011100f00030002000000"
    "0000040005171a3000000500010005040603"
)


def oracle_build_tns_connect(connect_string):
    p = bytearray(66)
    struct.pack_into(">HH", p, 0, 0x0140, 0x012C)
    struct.pack_into(">H", p, 4, 0x0041)
    struct.pack_into(">H", p, 6, 0x2000)
    struct.pack_into(">H", p, 8, 0xFFFF)
    struct.pack_into(">H", p, 10, 0x7F08)
    struct.pack_into(">H", p, 14, 0x0100)
    struct.pack_into(">H", p, 16, len(connect_string))
    struct.pack_into(">H", p, 18, 74)
    struct.pack_into(">I", p, 20, 0x1400)
    p[24:26] = b"\x41\x41"
    struct.pack_into(">H", p, 52, 0x2000)
    struct.pack_into(">H", p, 54, 0x0020)
    payload = bytes(p) + connect_string
    return struct.pack(">HHBBH", 8 + len(payload), 0, 1, 0, 0) + payload


def oracle_xdb_connect_string(host, port, service):
    return (
        "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=%s)(PORT=%d))"
        "(CONNECT_DATA=(SERVICE_NAME=%s)(PRESENTATION=HTTP)(SESSION=RAW)))"
        % (host, port, service)
    ).encode()


class OracleXdbConnection:
    def __init__(self, host, port=1521, service="FREEXDB", timeout=5.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""

        cs = oracle_xdb_connect_string(host, port, service)
        pkt = oracle_build_tns_connect(cs)
        self.sock.sendall(pkt)

        first = self._read(8)
        for _ in range(3):
            if first[4] != 11:  # TNS RESEND: listener wants the CONNECT again
                break
            self.sock.sendall(pkt)
            first = self._read(8)
        length = struct.unpack(">H", first[:2])[0]
        self.accept_body = self._read(length - 8)
        if first[4] != 2:
            raise RuntimeError("expected TNS ACCEPT, got packet type %d" % first[4])

        self.sock.sendall(ORACLE_XDB_NA_PKT)
        hdr = self._read(8)
        length = struct.unpack(">I", hdr[:4])[0]
        self.na_resp = self._read(length - 8)
        if self.na_resp[2:6] != b"\xde\xad\xbe\xef":
            raise RuntimeError("unexpected Oracle Net NA response")

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send_app(self, data):
        # Negotiated SDU is 8192; each TNS DATA packet carries a 10-byte
        # header (8-byte TNS header + 2-byte data flags).
        chunk_size = 8192 - 10
        for off in range(0, len(data), chunk_size):
            part = data[off:off + chunk_size]
            body = b"\x00\x00" + part
            header = struct.pack(">IBBH", 8 + len(body), 6, 0x20, 0)
            self.sock.sendall(header + body)

    def read_tns_packet(self):
        """Read one TNS DATA packet (4-byte length prefix) from the socket."""
        hdr = b""
        while len(hdr) < 4:
            chunk = self.sock.recv(65536)
            if not chunk:
                return None
            hdr += chunk
        n = struct.unpack(">I", hdr[:4])[0]
        if n < 4 or n > (1 << 20):
            return None
        buf = hdr
        while len(buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        return buf

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

def fingerprint_na_version(na_resp):
    """Return the Oracle version string from the NA negotiation response.

    The version record appears as 00 04 00 05 <4 bytes> inside the response;
    the 4 bytes encode major, minor, patch (BCD nibbles) and build, e.g.
    17 1a 30 00 = 23.26.3.0.0.
    """
    i = na_resp.find(b"\x00\x04\x00\x05")
    if i < 0 or i + 8 > len(na_resp):
        return None
    b = na_resp[i + 4:i + 8]
    return "%d.%d.%d.%d.%d" % (b[0], b[1], b[2] >> 4, b[2] & 0x0F, b[3])

def probe_xdb_auth_signature(
    host: str,
    port: int = 1521,
    service: str = "FREEXDB",
    log: Optional[Callable[[str], None]] = None,
) -> int:
    """Return 0 vulnerable, 1 fixed, 2 unknown (Oracle24Shell auth oracle)."""
    conn = OracleXdbConnection(host, port, service)
    try:
        version = fingerprint_na_version(conn.na_resp)
        if log:
            log("[*] fingerprint: %s" % version)

        benign = b'GET / HTTP/1.1\r\nHost: x\r\nAuthorization: aws "A":x\r\n\r\n'
        conn.send_app(benign)
        rb = conn.read_tns_packet()

        malformed = b'GET / HTTP/1.1\r\nHost: x\r\nAuthorization: aws ":x\r\n\r\n'
        conn.send_app(malformed)
        rm = conn.read_tns_packet()

        marker = XDB_AUTH_PROBE_RECOVERY_MARKER
        vb = rb is not None and marker in rb
        vm = rm is not None and marker in rm

        if vb and vm:
            sig, rc = "vulnerable-signature", 0
        elif vb and not vm:
            sig, rc = "fixed-signature", 1
        else:
            sig, rc = "unknown", 2
        if log:
            log(
                "[*] auth probe: %s (benign %d bytes, malformed %d bytes)"
                % (sig, len(rb) if rb else 0, len(rm) if rm else 0)
            )
        return rc
    finally:
        conn.close()


class OracleXdbTns:
    """Mixin: TNS/XDB connection and CVE-2026-127507 auth signature probe."""

    def oracle_xdb_service(self, service=None) -> str:
        if service is not None:
            return str(service).strip() or "FREEXDB"
        opt = getattr(self, "service", None)
        return str(opt or "FREEXDB").strip() or "FREEXDB"

    def oracle_xdb_timeout(self, timeout=None) -> float:
        if timeout is not None:
            return float(timeout)
        return float(getattr(self, "timeout", None) or 3)

    def oracle_xdb_open(
        self,
        host=None,
        port=None,
        service=None,
        timeout=None,
    ) -> OracleXdbConnection:
        host = host or getattr(self, "target", None)
        port = int(port if port is not None else getattr(self, "port", 1521))
        return OracleXdbConnection(
            host,
            port,
            self.oracle_xdb_service(service),
            timeout=self.oracle_xdb_timeout(timeout),
        )

    def oracle_xdb_probe_auth(
        self,
        host=None,
        port=None,
        service=None,
        log=None,
    ) -> int:
        host = host or getattr(self, "target", None)
        port = int(port if port is not None else getattr(self, "port", 1521))
        return probe_xdb_auth_signature(
            host,
            port,
            self.oracle_xdb_service(service),
            log=log,
        )

    def oracle_xdb_fingerprint(self, host=None, port=None, service=None) -> str:
        conn = self.oracle_xdb_open(host=host, port=port, service=service)
        try:
            return fingerprint_na_version(conn.na_resp) or ""
        finally:
            conn.close()

