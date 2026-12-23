#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
SNMP Client Library for KittySploit
Supports SNMP v1 / v2c / v3 (USM):
- get(oid)
- get_next(oid)
- walk(oid, max_results)
- system/network/snmp stats helpers
- enumerate_communities(list)
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
import logging
import time

from lib.protocols.snmp.backend import (
    PYSNMP_BACKEND,
    SnmpAuth,
    snmp_available,
    snmp_get,
    snmp_set,
    snmp_walk,
    test_credential,
)

logger = logging.getLogger(__name__)

PYSNMP_HLAPI_AVAILABLE = snmp_available()


@dataclass
class SNMPMessage:
    version: int
    community: str
    pdu_type: int
    request_id: int
    error_status: int
    error_index: int
    variable_bindings: List[Tuple[str, Any]]


class SNMPClient:
    V1 = 0
    V2C = 1
    V3 = 3

    OIDS = {
        "system_description": "1.3.6.1.2.1.1.1.0",
        "system_uptime": "1.3.6.1.2.1.1.3.0",
        "system_contact": "1.3.6.1.2.1.1.4.0",
        "system_name": "1.3.6.1.2.1.1.5.0",
        "system_location": "1.3.6.1.2.1.1.6.0",
        "system_services": "1.3.6.1.2.1.1.7.0",
        "interfaces_number": "1.3.6.1.2.1.2.1.0",
        "ip_forwarding": "1.3.6.1.2.1.4.1.0",
        "tcp_connections": "1.3.6.1.2.1.6.1.0",
        "udp_listeners": "1.3.6.1.2.1.7.1.0",
        "snmp_in_packets": "1.3.6.1.2.1.11.1.0",
        "snmp_out_packets": "1.3.6.1.2.1.11.2.0",
    }

    def __init__(
        self,
        host: str,
        port: int = 161,
        community: str = "public",
        version: int = V2C,
        timeout: int = 5,
        retries: int = 1,
        username: str = "",
        auth_key: str = "",
        priv_key: str = "",
        auth_protocol: str = "sha",
        priv_protocol: str = "aes128",
    ):
        self.host = host
        self.port = port
        self.community = community
        self.version = version
        self.timeout = timeout
        self.retries = retries
        self.username = username
        self.auth_key = auth_key
        self.priv_key = priv_key
        self.auth_protocol = auth_protocol
        self.priv_protocol = priv_protocol
        self.logger = logger

        if not PYSNMP_HLAPI_AVAILABLE:
            raise ImportError(
                "pysnmp is unavailable (install pysnmp; backend="
                f"{PYSNMP_BACKEND!r})"
            )

        self._engine = None
        if PYSNMP_BACKEND == "legacy":
            from pysnmp.hlapi import SnmpEngine

            self._engine = SnmpEngine()

    def _auth(self) -> SnmpAuth:
        ver = int(self.version)
        if ver == self.V3:
            snmp_ver = 3
        elif ver == self.V1:
            snmp_ver = 0
        else:
            snmp_ver = 1
        return SnmpAuth(
            version=snmp_ver,
            community=str(self.community or "public"),
            username=str(self.username or ""),
            auth_key=str(self.auth_key or ""),
            priv_key=str(self.priv_key or ""),
            auth_protocol=str(self.auth_protocol or "sha"),
            priv_protocol=str(self.priv_protocol or "aes128"),
        )

    def get(self, oid: str) -> Optional[Any]:
        try:
            return snmp_get(
                self.host,
                int(self.port),
                oid,
                self._auth(),
                timeout=float(self.timeout),
                retries=int(self.retries),
                engine=self._engine,
            )
        except Exception as e:
            self.logger.error(f"SNMP GET failed for OID {oid}: {e}")
            return None

    def get_next(self, oid: str) -> Optional[Tuple[str, Any]]:
        walked = self.walk(oid, max_results=1)
        if not walked:
            return None
        item = next(iter(walked.items()))
        return item

    def set(self, oid: str, value: str) -> Dict[str, Any]:
        try:
            return snmp_set(
                self.host,
                int(self.port),
                oid,
                str(value),
                self._auth(),
                timeout=float(self.timeout),
                retries=int(self.retries),
                engine=self._engine,
            )
        except Exception as e:
            self.logger.error(f"SNMP SET failed for OID {oid}: {e}")
            return {"success": False, "error_indication": str(e)[:200]}

    def walk(self, oid: str, max_results: int = 100) -> Dict[str, Any]:
        try:
            return snmp_walk(
                self.host,
                int(self.port),
                oid,
                self._auth(),
                timeout=float(self.timeout),
                retries=int(self.retries),
                max_results=max_results,
                engine=self._engine,
            )
        except Exception as e:
            self.logger.error(f"SNMP WALK failed for OID {oid}: {e}")
            return {}

    def get_system_info(self) -> Dict[str, Any]:
        info = {}
        for key, oid in self.OIDS.items():
            if key.startswith("system_"):
                v = self.get(oid)
                if v is not None:
                    info[key] = v
        return info

    def get_network_info(self) -> Dict[str, Any]:
        info = {}
        for key in ["interfaces_number", "ip_forwarding", "tcp_connections", "udp_listeners"]:
            oid = self.OIDS.get(key)
            if oid:
                v = self.get(oid)
                if v is not None:
                    info[key] = v
        return info

    def get_snmp_stats(self) -> Dict[str, Any]:
        stats = {}
        for key, oid in self.OIDS.items():
            if key.startswith("snmp_"):
                v = self.get(oid)
                if v is not None:
                    stats[key] = v
        return stats

    def enumerate_communities(self, communities: List[str]) -> List[str]:
        valid = []
        original = self.community
        original_version = self.version
        try:
            self.version = self.V2C if self.version == self.V3 else self.version
            for c in communities:
                self.community = c
                if test_credential(
                    self.host,
                    int(self.port),
                    self._auth(),
                    timeout=float(self.timeout),
                    retries=int(self.retries),
                ):
                    valid.append(c)
                    self.logger.info(f"Valid community found: {c}")
        finally:
            self.community = original
            self.version = original_version
        return valid

    def test_connectivity(self) -> bool:
        return test_credential(
            self.host,
            int(self.port),
            self._auth(),
            timeout=float(self.timeout),
            retries=int(self.retries),
        )

    def test_v3_credential(
        self,
        username: str,
        auth_key: str = "",
        priv_key: str = "",
        auth_protocol: Optional[str] = None,
        priv_protocol: Optional[str] = None,
    ) -> bool:
        auth = SnmpAuth(
            version=3,
            username=str(username),
            auth_key=str(auth_key or ""),
            priv_key=str(priv_key or ""),
            auth_protocol=str(auth_protocol or self.auth_protocol or "sha"),
            priv_protocol=str(priv_protocol or self.priv_protocol or "aes128"),
        )
        return test_credential(
            self.host,
            int(self.port),
            auth,
            timeout=float(self.timeout),
            retries=int(self.retries),
        )