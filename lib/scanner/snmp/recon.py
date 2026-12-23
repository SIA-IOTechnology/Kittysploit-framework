#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP recon — delegates to :class:`SnmpScanner`."""

from __future__ import annotations

from typing import Any, Dict

from lib.scanner.snmp.client import (
    HR_SW_NAME_OID,
    IP_NET_MEDIA_OID,
    IP_ROUTE_DEST_OID,
    IP_ROUTE_NEXTHOP_OID,
    SYS_LOCATION_OID,
    SnmpScanner,
)


def probe_snmp_write_access(
    host: str,
    port: int = 161,
    community: str = "private",
    version: int = 1,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    scanner = SnmpScanner(host, port, community=community, version=version, timeout=timeout)
    return scanner.probe_write_access()


def collect_snmp_routes(
    host: str,
    port: int = 161,
    community: str = "public",
    version: int = 1,
    timeout: float = 5.0,
    max_routes: int = 48,
) -> Dict[str, Any]:
    scanner = SnmpScanner(host, port, community=community, version=version, timeout=timeout)
    return scanner.collect_routes(max_routes=max_routes)


def collect_snmp_arp_table(
    host: str,
    port: int = 161,
    community: str = "public",
    version: int = 1,
    timeout: float = 5.0,
    max_entries: int = 64,
) -> Dict[str, Any]:
    scanner = SnmpScanner(host, port, community=community, version=version, timeout=timeout)
    return scanner.collect_arp_neighbors(max_entries=max_entries)


def collect_snmp_software(
    host: str,
    port: int = 161,
    community: str = "public",
    version: int = 1,
    timeout: float = 5.0,
    max_packages: int = 40,
) -> Dict[str, Any]:
    scanner = SnmpScanner(host, port, community=community, version=version, timeout=timeout)
    return scanner.collect_software(max_packages=max_packages)