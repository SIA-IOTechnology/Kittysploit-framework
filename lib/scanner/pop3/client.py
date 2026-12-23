#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""POP3 scanner client + mixin for auxiliary modules."""

from __future__ import annotations

import re
import socket
from typing import Any, Dict, List, Optional

from lib.protocols.tcp.tcp_scanner_client import _get_opt


class Pop3Scanner:
    def __init__(self, host: str, port: int = 110, timeout: float = 8.0):
        self.host = str(host or "").strip()
        self.port = int(port)
        self.timeout = float(timeout)

    def open_session(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        return sock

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
        return b"".join(chunks).decode("utf-8", errors="replace").rstrip("\r\n")

    def read_greeting(self, sock: socket.socket) -> str:
        return self.read_line(sock)

    def capa(self, sock: socket.socket) -> Dict[str, Any]:
        result: Dict[str, Any] = {"ok": False, "lines": [], "capabilities": [], "error": ""}
        sock.sendall(b"CAPA\r\n")
        first = self.read_line(sock)
        result["lines"].append(first)
        if not first.upper().startswith("+OK"):
            result["error"] = first[:120]
            return result
        result["ok"] = True
        caps: List[str] = []
        while True:
            line = self.read_line(sock)
            if line == ".":
                break
            result["lines"].append(line)
            line = line.strip()
            if line:
                caps.append(line.split()[0].upper())
        result["capabilities"] = caps
        return result

    @staticmethod
    def auth_mechanisms(capabilities: List[str]) -> List[str]:
        methods: List[str] = []
        for cap in capabilities:
            if cap.upper().startswith("SASL") and " " in cap:
                methods.extend(cap.split()[1:])
            elif cap.upper() in ("USER", "APOP"):
                methods.append(cap.upper())
        # CAPA often lists "SASL PLAIN LOGIN" as one line — normalize from raw tokens
        for cap in capabilities:
            for match in re.finditer(r"\b(PLAIN|LOGIN|CRAM-MD5|DIGEST-MD5)\b", cap, re.I):
                label = match.group(1).upper()
                if label not in methods:
                    methods.append(label)
        return methods

    def probe_capabilities(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "detected": False,
            "banner": "",
            "capabilities": [],
            "auth_methods": [],
            "stls_offered": False,
            "error": "",
        }
        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            greeting = self.read_greeting(sock)
            result["banner"] = greeting.strip()[:240]
            if not greeting.upper().startswith("+OK"):
                result["error"] = "not_pop3"
                return result
            if "POP3" not in greeting.upper() and "ready" not in greeting.lower():
                # Still allow generic +OK banners
                pass
            result["detected"] = True
            capa = self.capa(sock)
            if not capa.get("ok"):
                result["error"] = capa.get("error") or "capa_failed"
                return result
            caps = list(capa.get("capabilities") or [])
            result["capabilities"] = caps
            result["auth_methods"] = self.auth_mechanisms(caps)
            result["stls_offered"] = "STLS" in {c.upper() for c in caps}
            sock.sendall(b"QUIT\r\n")
            try:
                self.read_line(sock)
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


class Pop3ScannerMixin:
    """``class Module(Auxiliary, Tcp_scanner_client, Pop3ScannerMixin)``."""

    def pop3_host(self) -> str:
        if hasattr(self, "_host"):
            host = self._host()
            if host:
                return host
        for name in ("target", "rhost"):
            raw = _get_opt(self, name)
            if raw:
                return str(raw).split(":")[0].strip()
        return ""

    def pop3_port(self) -> int:
        if hasattr(self, "_port"):
            return int(self._port())
        return int(_get_opt(self, "port") or 110)

    def pop3_timeout(self) -> float:
        if hasattr(self, "_timeout"):
            return float(self._timeout())
        return float(_get_opt(self, "timeout") or 8)

    def pop3_scanner(self, host: str = "", port: int = 0, timeout: float = 0) -> Pop3Scanner:
        return Pop3Scanner(
            host or self.pop3_host(),
            port or self.pop3_port(),
            timeout or self.pop3_timeout(),
        )