#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP scanner client + mixin for auxiliary/scanner modules."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from lib.protocols.tcp.tcp_scanner_client import _get_opt

DEFAULT_COMMUNITIES = [
    "public",
    "private",
    "community",
    "manager",
    "cisco",
    "admin",
    "default",
]

SYS_LOCATION_OID = "1.3.6.1.2.1.1.6.0"
IP_ROUTE_DEST_OID = "1.3.6.1.2.1.4.21.1.1"
IP_ROUTE_NEXTHOP_OID = "1.3.6.1.2.1.4.21.1.7"
IP_NET_MEDIA_OID = "1.3.6.1.2.1.4.22.1.2"
HR_SW_NAME_OID = "1.3.6.1.2.1.25.6.3.1.2"


class SnmpScanner:
    """SNMP v1/v2c/v3 probe client (compose or subclass in modules)."""

    def __init__(
        self,
        host: str,
        port: int = 161,
        community: str = "public",
        version: int = 1,
        timeout: float = 5.0,
        username: str = "",
        auth_key: str = "",
        priv_key: str = "",
        auth_protocol: str = "sha",
        priv_protocol: str = "aes128",
    ):
        from lib.protocols.snmp.snmp_client import SNMPClient

        self.host = str(host or "").strip()
        self.port = int(port)
        self.community = str(community or "public")
        self.timeout = float(timeout)
        self._snmp_version = (
            SNMPClient.V1 if int(version) == 0 else SNMPClient.V2C if int(version) != 3 else SNMPClient.V3
        )
        self._username = username
        self._auth_key = auth_key
        self._priv_key = priv_key
        self._auth_protocol = auth_protocol
        self._priv_protocol = priv_protocol
        self._client: Optional[Any] = None

    def protocol_client(self):
        if self._client is None:
            from lib.protocols.snmp.snmp_client import SNMPClient

            self._client = SNMPClient(
                host=self.host,
                port=self.port,
                community=self.community,
                version=self._snmp_version,
                timeout=int(self.timeout),
                username=self._username,
                auth_key=self._auth_key,
                priv_key=self._priv_key,
                auth_protocol=self._auth_protocol,
                priv_protocol=self._priv_protocol,
            )
        else:
            self._client.community = self.community
        return self._client

    @staticmethod
    def available() -> bool:
        from lib.protocols.snmp.snmp_client import PYSNMP_HLAPI_AVAILABLE

        return bool(PYSNMP_HLAPI_AVAILABLE)

    @staticmethod
    def _oid_suffix(oid: str, base: str) -> str:
        if not oid.startswith(base):
            return ""
        return oid[len(base) :].lstrip(".")

    def probe_communities(
        self,
        communities: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "target": self.host,
            "port": self.port,
            "valid_communities": [],
            "systems": [],
            "error": "",
        }
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        comms = communities or list(DEFAULT_COMMUNITIES)
        try:
            client = self.protocol_client()
            valid = client.enumerate_communities(comms)
            result["valid_communities"] = valid
            for community in valid[:3]:
                self.community = community
                client.community = community
                result["systems"].append(
                    {"community": community, "system": client.get_system_info()}
                )
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result

    def get_system_info(self) -> Dict[str, Any]:
        if not self.available():
            return {"error": "pysnmp_not_installed"}
        client = self.protocol_client()
        if not client.test_connectivity():
            return {"error": "auth_failed"}
        return {
            "system": client.get_system_info(),
            "network": client.get_network_info(),
            "snmp_stats": client.get_snmp_stats(),
        }

    def walk_interfaces(self, max_results: int = 32) -> List[Dict[str, str]]:
        client = self.protocol_client()
        walked = client.walk("1.3.6.1.2.1.2.2.1.2", max_results=max_results)
        return [{"oid": oid, "descr": str(val)[:120]} for oid, val in walked.items() if val]

    def probe_write_access(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "writable": False,
            "community": self.community,
            "oid": SYS_LOCATION_OID,
            "original": "",
            "error": "",
        }
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        client = self.protocol_client()
        if not client.test_connectivity():
            result["error"] = "community_not_readable"
            return result

        original = client.get(SYS_LOCATION_OID)
        original_s = "" if original is None else str(original)
        result["original"] = original_s[:200]
        marker = "kittysploit-write-probe"
        if original_s == marker:
            marker = f"{marker}-alt"

        set_try = client.set(SYS_LOCATION_OID, marker)
        if not set_try.get("success"):
            result["error"] = (
                set_try.get("error_status") or set_try.get("error_indication") or "set_denied"
            )
            return result

        after = client.get(SYS_LOCATION_OID)
        if str(after) == marker:
            result["writable"] = True
            client.set(SYS_LOCATION_OID, original_s)
        else:
            result["error"] = "set_unconfirmed"
        return result

    def collect_routes(self, max_routes: int = 48) -> Dict[str, Any]:
        result: Dict[str, Any] = {"routes": [], "error": ""}
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        client = self.protocol_client()
        if not client.test_connectivity():
            result["error"] = "auth_failed"
            return result

        dests = client.walk(IP_ROUTE_DEST_OID, max_results=max_routes)
        nexthops = client.walk(IP_ROUTE_NEXTHOP_OID, max_results=max_routes)
        routes: List[Dict[str, str]] = []
        for oid, dest in dests.items():
            idx = self._oid_suffix(oid, IP_ROUTE_DEST_OID)
            hop_oid = f"{IP_ROUTE_NEXTHOP_OID}.{idx}" if idx else ""
            routes.append(
                {
                    "destination": str(dest)[:64],
                    "next_hop": str(nexthops.get(hop_oid, ""))[:64],
                }
            )
        result["routes"] = routes[:max_routes]
        return result

    def collect_arp_neighbors(self, max_entries: int = 64) -> Dict[str, Any]:
        result: Dict[str, Any] = {"neighbors": [], "error": ""}
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        client = self.protocol_client()
        if not client.test_connectivity():
            result["error"] = "auth_failed"
            return result

        walked = client.walk(IP_NET_MEDIA_OID, max_results=max_entries)
        neighbors: List[Dict[str, str]] = []
        for oid, mac in walked.items():
            suffix = self._oid_suffix(oid, IP_NET_MEDIA_OID)
            parts = suffix.split(".")
            ip_hint = ".".join(parts[-4:]) if len(parts) >= 5 else ""
            neighbors.append(
                {"ip": ip_hint, "mac": str(mac)[:64], "oid_suffix": suffix[:80]}
            )
        result["neighbors"] = neighbors
        return result

    def collect_software(self, max_packages: int = 40) -> Dict[str, Any]:
        result: Dict[str, Any] = {"packages": [], "error": ""}
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        client = self.protocol_client()
        if not client.test_connectivity():
            result["error"] = "auth_failed"
            return result

        walked = client.walk(HR_SW_NAME_OID, max_results=max_packages)
        packages = [str(name)[:120] for _oid, name in walked.items() if str(name).strip()]
        result["packages"] = packages[:max_packages]
        return result

    def probe_ios_config(self) -> Dict[str, object]:
        result: Dict[str, object] = {
            "detected": False,
            "cisco": False,
            "sysdescr": "",
            "sysname": "",
            "ios_image": "",
            "config_copy_mib": False,
            "running_last_changed": "",
            "error": "",
        }
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        try:
            from lib.protocols.snmp.snmp_client import SNMPClient

            client = self.protocol_client()
            sysdescr = client.get(SNMPClient.OIDS["system_description"])
            if not sysdescr:
                result["error"] = "no_sysdescr"
                return result
            result["detected"] = True
            result["sysdescr"] = str(sysdescr)[:300]
            low = str(sysdescr).lower()
            result["cisco"] = "cisco" in low or "ios" in low

            sysname = client.get(SNMPClient.OIDS["system_name"])
            if sysname:
                result["sysname"] = str(sysname)[:120]

            for oid in (
                "1.3.6.1.4.1.9.2.1.73.0",
                "1.3.6.1.4.1.9.9.25.1.1.1.2.5",
                "1.3.6.1.4.1.9.9.25.1.1.1.2.6",
            ):
                val = client.get(oid)
                if val and str(val) not in ("No Such Object currently exists at this OID", "None"):
                    result["ios_image"] = str(val)[:200]
                    result["cisco"] = True
                    break

            copy_hint = client.get("1.3.6.1.4.1.9.9.96.1.1.1.1.2.1")
            if copy_hint is not None and str(copy_hint) not in (
                "No Such Object currently exists at this OID",
                "None",
            ):
                result["config_copy_mib"] = True
                result["cisco"] = True

            changed = client.get("1.3.6.1.4.1.9.9.43.1.1.1.0")
            if changed:
                result["running_last_changed"] = str(changed)[:80]
                result["cisco"] = True
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result

    def probe_win32_users(self, max_users: int = 40) -> Dict[str, object]:
        result: Dict[str, object] = {"detected": False, "users": [], "error": ""}
        if not self.available():
            result["error"] = "pysnmp_not_installed"
            return result
        base = "1.3.6.1.4.1.77.1.2.25"
        try:
            client = self.protocol_client()
            users: List[str] = []
            walked = client.walk(base, max_results=max_users * 3)
            for oid_s, val in walked.items():
                text = str(val).strip()
                if text and text not in ("None", "") and not text.startswith("1.3.6"):
                    users.append(text[:64])
                    continue
                suffix = str(oid_s)[len(base) :].lstrip(".")
                parts = [p for p in suffix.split(".") if p.isdigit()]
                chars = []
                for p in parts[1:]:
                    n = int(p)
                    if 32 <= n < 127:
                        chars.append(chr(n))
                name = "".join(chars).strip()
                if name:
                    users.append(name[:64])
            if not users:
                for i in range(1, 16):
                    val = client.get(f"{base}.1.1.{i}")
                    if val and str(val) not in ("None", ""):
                        users.append(str(val)[:64])
            seen = set()
            uniq = []
            for u in users:
                if u not in seen:
                    seen.add(u)
                    uniq.append(u)
            users = uniq[:max_users]
            result["users"] = users
            result["detected"] = bool(users)
            if not users:
                result["error"] = "no_users"
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result

    def test_v3_credential(
        self,
        username: str,
        auth_key: str = "",
        priv_key: str = "",
        auth_protocol: Optional[str] = None,
        priv_protocol: Optional[str] = None,
    ) -> bool:
        from lib.protocols.snmp.snmp_client import SNMPClient

        self._snmp_version = SNMPClient.V3
        self._username = username
        self._auth_key = auth_key
        self._priv_key = priv_key
        self._client = None
        client = self.protocol_client()
        return client.test_v3_credential(
            username=username,
            auth_key=auth_key,
            priv_key=priv_key,
            auth_protocol=auth_protocol or self._auth_protocol,
            priv_protocol=priv_protocol or self._priv_protocol,
        )


class SnmpScannerMixin:
    """
    Mixin: ``class Module(Auxiliary, SnmpScannerMixin)`` with options target, port, community, version.
    """

    def snmp_host(self) -> str:
        for name in ("target", "rhost"):
            raw = _get_opt(self, name)
            if raw:
                return str(raw).split(":")[0].strip()
        return ""

    def snmp_port(self) -> int:
        return int(_get_opt(self, "port") or 161)

    def snmp_timeout(self) -> float:
        return float(_get_opt(self, "timeout") or 5)

    def snmp_community(self) -> str:
        return str(_get_opt(self, "community") or "public")

    def snmp_version_choice(self) -> int:
        """Map OptChoice '1'/'2' to 0/1; pass 3 for v3 modules explicitly."""
        version = str(_get_opt(self, "version") or "2")
        return 0 if version == "1" else 1

    def snmp_scanner(
        self,
        host: str = "",
        port: int = 0,
        community: str = "",
        version: Optional[int] = None,
        timeout: float = 0,
    ) -> SnmpScanner:
        return SnmpScanner(
            host=host or self.snmp_host(),
            port=port or self.snmp_port(),
            community=community or self.snmp_community(),
            version=version if version is not None else self.snmp_version_choice(),
            timeout=timeout or self.snmp_timeout(),
        )