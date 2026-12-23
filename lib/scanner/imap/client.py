#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IMAP scanner client + mixin for auxiliary modules."""

from __future__ import annotations

import socket
from typing import Any, Dict, List, Optional, Tuple

from lib.protocols.tcp.tcp_scanner_client import _get_opt


class ImapScanner:
    def __init__(self, host: str, port: int = 143, timeout: float = 8.0):
        self.host = str(host or "").strip()
        self.port = int(port)
        self.timeout = float(timeout)
        self._tag = 0

    def open_session(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        return sock

    def _next_tag(self) -> str:
        self._tag += 1
        return f"k{self._tag:03d}"

    @staticmethod
    def read_line(sock: socket.socket) -> str:
        chunks: List[bytes] = []
        while True:
            data = sock.recv(1)
            if not data:
                break
            chunks.append(data)
            if data == b"\n":
                break
            if len(chunks) > 65536:
                break
        return b"".join(chunks).decode("utf-8", errors="replace").rstrip("\r\n")

    def read_greeting(self, sock: socket.socket) -> str:
        return self.read_line(sock)

    def command(self, sock: socket.socket, cmd: str, tag: str = "") -> Tuple[str, List[str]]:
        tag = tag or self._next_tag()
        sock.sendall(f"{tag} {cmd}\r\n".encode("ascii", errors="ignore"))
        lines: List[str] = []
        while True:
            line = self.read_line(sock)
            if not line:
                break
            lines.append(line)
            if line.startswith(f"{tag} "):
                break
        return tag, lines

    @staticmethod
    def parse_capabilities(lines: List[str]) -> List[str]:
        caps: List[str] = []
        seen: set[str] = set()
        for line in lines:
            upper = line.upper()
            if "CAPABILITY" not in upper:
                continue
            if upper.startswith("* CAPABILITY"):
                tokens = line.split(None, 2)
                body = tokens[2] if len(tokens) > 2 else ""
            else:
                start = upper.find("CAPABILITY")
                body = line[start + len("CAPABILITY") :]
            for part in body.split():
                key = part.upper()
                if key in {"OK", "CAPABILITY"} or key.startswith("K") and key[1:].isdigit():
                    continue
                if key not in seen:
                    seen.add(key)
                    caps.append(part)
        return caps[:80]

    @staticmethod
    def auth_mechanisms(capabilities: List[str]) -> List[str]:
        methods: List[str] = []
        for cap in capabilities:
            upper = cap.upper()
            if upper.startswith("AUTH="):
                methods.append(cap.split("=", 1)[1])
        return methods

    def probe_capabilities(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "detected": False,
            "banner": "",
            "capabilities": [],
            "auth_methods": [],
            "starttls_offered": False,
            "login_disabled": False,
            "error": "",
        }
        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            greeting = self.read_greeting(sock)
            result["banner"] = greeting.strip()[:240]
            if not greeting.upper().startswith("* OK") and "IMAP" not in greeting.upper():
                result["error"] = "not_imap"
                return result
            result["detected"] = True
            _tag, lines = self.command(sock, "CAPABILITY")
            caps = self.parse_capabilities(lines)
            result["capabilities"] = caps
            result["auth_methods"] = self.auth_mechanisms(caps)
            upper_caps = {c.upper() for c in caps}
            result["starttls_offered"] = "STARTTLS" in upper_caps
            result["login_disabled"] = "LOGINDISABLED" in upper_caps
            try:
                self.command(sock, "LOGOUT")
            except Exception:
                pass
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


class ImapScannerMixin:
    """``class Module(Auxiliary, Tcp_scanner_client, ImapScannerMixin)``."""

    def imap_host(self) -> str:
        if hasattr(self, "_host"):
            host = self._host()
            if host:
                return host
        for name in ("target", "rhost"):
            raw = _get_opt(self, name)
            if raw:
                return str(raw).split(":")[0].strip()
        return ""

    def imap_port(self) -> int:
        if hasattr(self, "_port"):
            return int(self._port())
        return int(_get_opt(self, "port") or 143)

    def imap_timeout(self) -> float:
        if hasattr(self, "_timeout"):
            return float(self._timeout())
        return float(_get_opt(self, "timeout") or 8)

    def imap_scanner(self, host: str = "", port: int = 0, timeout: float = 0) -> ImapScanner:
        return ImapScanner(
            host or self.imap_host(),
            port or self.imap_port(),
            timeout or self.imap_timeout(),
        )