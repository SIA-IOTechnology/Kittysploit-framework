#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LAN host classification and discovery record merging (inherit as a mixin)."""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

class Host_classifier:
    """LAN discovery helpers. Use classmethods from commands; mixin for scanner modules:

    ``class Module(Scanner, Http_client, Host_classifier_mixin):``
    """

    BROADCAST_MACS = frozenset(
        {
            "ff-ff-ff-ff-ff-ff",
            "ff:ff:ff:ff:ff:ff",
        }
    )

    ROUTER_VENDOR_KEYWORDS = (
        "vantiva",
        "technicolor",
        "arris",
        "netgear",
        "tp-link",
        "tplink",
        "asus",
        "ubiquiti",
        "mikrotik",
        "cisco",
        "linksys",
        "d-link",
        "dlink",
        "huawei",
        "zte",
        "sagem",
        "sfr",
        "freebox",
        "livebox",
        "avm",
        "fritz",
        "synology",
        "qnap",
    )

    @classmethod
    def normalize_mac(cls, mac: str) -> str:
        return (mac or "").strip().lower().replace(":", "-")

    @classmethod
    def mac_is_broadcast(cls, mac: str) -> bool:
        return cls.normalize_mac(mac) in cls.BROADCAST_MACS

    @classmethod
    def mac_is_locally_administered(cls, mac: str) -> bool:
        clean = (mac or "").replace("-", "").replace(":", "")
        if len(clean) < 2:
            return False
        try:
            first = int(clean[:2], 16)
        except ValueError:
            return False
        return bool(first & 0x02)

    @classmethod
    def skip_ipv4(cls, ip: str) -> bool:
        """Filter broadcast, network, multicast and link-local targets."""
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return True
        if addr.version != 4:
            return True
        if addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return True
        if addr.is_private:
            last = int(addr) % 256
            if last in (0, 255):
                return True
        return False

    @classmethod
    def iter_host_addresses(cls, network) -> List[ipaddress.IPv4Address]:
        out: List[ipaddress.IPv4Address] = []
        for ip in network.hosts():
            if cls.skip_ipv4(str(ip)):
                continue
            out.append(ip)
        return out

    @classmethod
    def open_tcp_ports(cls, host: Dict[str, Any]) -> Set[int]:
        ports: Set[int] = set()
        for fp in host.get("service_fingerprints") or []:
            if isinstance(fp, dict) and str(fp.get("protocol", "")).lower() == "tcp":
                try:
                    ports.add(int(fp["port"]))
                except Exception:
                    pass
        for entry in host.get("services") or []:
            text = str(entry).lower()
            if text.startswith("tcp/"):
                try:
                    ports.add(int(text.split("/", 1)[1].split()[0]))
                except Exception:
                    pass
            elif "/" in text:
                try:
                    port = int(text.split("/")[1].split()[0].split("(")[0])
                    if "msrpc" in text or "netbios" in text or "http" in text:
                        ports.add(port)
                except Exception:
                    pass
        return ports

    @classmethod
    def _banner_blob(cls, host: Dict[str, Any]) -> str:
        parts: List[str] = []
        for key in ("vendor", "hostname"):
            parts.append(str(host.get(key) or ""))
        for fp in host.get("service_fingerprints") or []:
            if not isinstance(fp, dict):
                continue
            for key in ("name", "product", "version", "banner"):
                parts.append(str(fp.get(key) or ""))
        return " ".join(parts).lower()

    @classmethod
    def infer_device_type(cls, host: Dict[str, Any]) -> Tuple[str, str]:
        """Return (device_type, short_evidence)."""
        ports = cls.open_tcp_ports(host)
        vendor = str(host.get("vendor") or "")
        vendor_low = vendor.lower()
        blob = cls._banner_blob(host)
        hostname = str(host.get("hostname") or "").lower()

        if any(k in vendor_low for k in cls.ROUTER_VENDOR_KEYWORDS):
            return "Router / CPE", f"OUI {vendor}"

        if 631 in ports or 9100 in ports or 515 in ports:
            return "Printer", "IPP/JetDirect ports"

        if 3389 in ports:
            return "Windows host", "RDP 3389"

        if 445 in ports and (135 in ports or 139 in ports):
            return "Windows host", "SMB/RPC"

        if 22 in ports and 3389 not in ports and 445 not in ports:
            if 80 in ports or 443 in ports:
                return "Linux server", "SSH + HTTP(S)"
            return "Linux / Unix", "SSH 22"

        if 5900 in ports or 5901 in ports:
            return "Remote desktop", "VNC"

        if 1433 in ports:
            return "SQL server", "MSSQL"
        if 3306 in ports:
            return "SQL server", "MySQL"
        if 5432 in ports:
            return "SQL server", "PostgreSQL"

        if 80 in ports or 443 in ports or 8080 in ports:
            if "lighttpd" in blob or "uhttpd" in blob or "micro_httpd" in blob:
                return "Router / IoT", "embedded HTTP"
            if 22 not in ports and 445 not in ports and len(ports) <= 4:
                return "Web appliance", "HTTP(S) only"
            return "Web server", "HTTP(S)"

        if "mdns" in blob or hostname.endswith(".local"):
            return "IoT / media device", "mDNS"

        mac = host.get("mac") or ""
        if cls.mac_is_locally_administered(mac) and vendor in ("Unknown", ""):
            return "Virtual local host", "LAA MAC"

        methods = cls.method_tags(host)
        if methods == {"ARP"} and not ports:
            return "L2 host", "ARP only, no services"

        return "Unknown", ""

    @classmethod
    def method_tags(cls, host: Dict[str, Any]) -> Set[str]:
        tags: Set[str] = set()
        for item in host.get("methods") or []:
            if item:
                tags.add(str(item))
        legacy = str(host.get("method") or "")
        if legacy:
            for part in legacy.replace(";", ",").split(","):
                part = part.strip()
                if part:
                    tags.add(part)
        return tags

    @classmethod
    def format_method_tags(cls, host: Dict[str, Any]) -> str:
        order = ("ARP", "PING", "TCP", "UDP", "NetBIOS", "mDNS")
        tags = cls.method_tags(host)
        known = [m for m in order if m in tags]
        rest = sorted(tags - set(known))
        return ", ".join(known + rest)

    @classmethod
    def merge_host(cls, existing: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
        merged = dict(existing)

        if existing.get("mac") and existing.get("mac") != "Unknown":
            merged["mac"] = existing["mac"]
        elif new.get("mac") and new.get("mac") != "Unknown":
            merged["mac"] = new["mac"]

        if new.get("hostname") and new.get("hostname") not in ("Unknown", "mDNS Device"):
            merged["hostname"] = new["hostname"]
        elif not merged.get("hostname") or merged.get("hostname") == "Unknown":
            merged["hostname"] = existing.get("hostname") or new.get("hostname") or "Unknown"

        merged["services"] = sorted(
            set(existing.get("services") or []) | set(new.get("services") or [])
        )

        fp_map: Dict[Tuple[Any, Any], Dict[str, Any]] = {}
        for fp in (existing.get("service_fingerprints") or []) + (new.get("service_fingerprints") or []):
            if not isinstance(fp, dict) or fp.get("port") is None:
                continue
            fp_map[(fp.get("protocol"), fp.get("port"))] = fp
        merged["service_fingerprints"] = sorted(
            fp_map.values(),
            key=lambda item: (item.get("protocol", ""), int(item.get("port", 0))),
        )

        merged["suggested_modules"] = sorted(
            set(existing.get("suggested_modules") or []) | set(new.get("suggested_modules") or [])
        )

        methods = cls.method_tags(existing) | cls.method_tags(new)
        for key in ("method", "methods"):
            tag = new.get(key)
            if isinstance(tag, str) and tag:
                for part in tag.replace(";", ",").split(","):
                    part = part.strip()
                    if part:
                        methods.add(part)
            elif isinstance(tag, list):
                methods.update(str(x) for x in tag if x)
        merged["methods"] = sorted(methods)
        merged["method"] = cls.format_method_tags(merged)

        return merged

    @classmethod
    def filter_hosts(cls, hosts: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        filtered: Dict[str, Dict[str, Any]] = {}
        for ip, host in hosts.items():
            if cls.skip_ipv4(ip):
                continue
            mac = str(host.get("mac") or "")
            if cls.mac_is_broadcast(mac):
                continue
            filtered[ip] = host
        return filtered

    @classmethod
    def enrich_device_types(cls, hosts: Dict[str, Dict[str, Any]]) -> None:
        for host in hosts.values():
            dtype, hint = cls.infer_device_type(host)
            host["device_type"] = dtype
            if hint:
                host["device_hint"] = hint