#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local callback address selection for blind HTTP fetches (inherit as a mixin)."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from typing import List, Optional

from core.framework.base_module import BaseModule


class Callback_hosts(BaseModule):
    """``class Module(Exploit, Http_client, Callback_hosts)``."""

    @classmethod
    def route_source_ip(cls, target_host: str, target_port: int) -> Optional[str]:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((target_host, int(target_port)))
            return sock.getsockname()[0]
        except Exception:
            return None
        finally:
            if sock is not None:
                sock.close()

    @classmethod
    def local_ipv4_addrs(cls) -> List[str]:
        addrs: List[str] = []
        try:
            out = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if out.returncode == 0:
                by_dev: dict[str, list[str]] = {}
                for line in out.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[2] == "inet":
                        dev, ip = parts[1].split("@")[0], parts[3].split("/")[0]
                        if not ip.startswith("127."):
                            by_dev.setdefault(dev, []).append(ip)
                rt = subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                dflt_ips: List[str] = []
                if rt.returncode == 0:
                    match = re.search(r"\bdev\s+(\S+)", rt.stdout)
                    if match:
                        dflt_ips = by_dev.get(match.group(1).split("@")[0], [])
                for ip in dflt_ips + [ip for ips in by_dev.values() for ip in ips]:
                    if ip not in addrs:
                        addrs.append(ip)
        except Exception:
            pass
        try:
            import fcntl
            import struct

            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for _, ifname in socket.if_nameindex():
                    try:
                        ifreq = struct.pack("256s", ifname[:15].encode("utf-8"))
                        res = fcntl.ioctl(s.fileno(), 0x8915, ifreq)
                        ip = socket.inet_ntoa(res[20:24])
                        if not ip.startswith("127.") and ip not in addrs:
                            addrs.append(ip)
                    except OSError:
                        continue
            finally:
                s.close()
        except Exception:
            pass
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if ip not in addrs and not ip.startswith("127."):
                    addrs.append(ip)
        except Exception:
            pass
        return addrs

    @classmethod
    def is_loopback_host(cls, host: str) -> bool:
        if (host or "").lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    @classmethod
    def host_candidates(
        cls,
        target_host: str,
        target_port: int,
        explicit: Optional[str] = None,
    ) -> List[str]:
        if explicit:
            return [explicit.strip()]
        addrs = cls.local_ipv4_addrs()
        if cls.is_loopback_host(target_host):
            ordered = addrs + ["127.0.0.1"]
        else:
            src = cls.route_source_ip(target_host, target_port)
            ordered = ([src] if src else []) + [a for a in addrs if a != src]
        seen: List[str] = []
        for addr in ordered:
            if addr and addr not in seen:
                seen.append(addr)
        return seen

    def callback_target_host(self) -> str:
        for name in ("rhost", "target"):
            raw = getattr(self, name, None)
            if hasattr(raw, "value"):
                raw = raw.value
            if raw:
                return str(raw).split(":")[0].strip()
        return ""

    def callback_target_port(self) -> int:
        for name in ("port", "rport"):
            raw = getattr(self, name, None)
            if hasattr(raw, "value"):
                raw = raw.value
            if raw:
                try:
                    return int(raw)
                except Exception:
                    pass
        return 80

    def callback_host_candidates(self, explicit: str = "") -> List[str]:
        manual = (explicit or "").strip()
        if not manual:
            raw = getattr(self, "callback_host", None)
            if hasattr(raw, "value"):
                raw = raw.value
            manual = str(raw or "").strip()
        if not manual:
            lhost = getattr(self, "lhost", None)
            if hasattr(lhost, "value"):
                lhost = lhost.value
            manual = str(lhost or "").strip()
        return self.host_candidates(
            self.callback_target_host(),
            self.callback_target_port(),
            manual or None,
        )