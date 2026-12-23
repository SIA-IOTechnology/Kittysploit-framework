#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP IOS / Windows probes — delegates to :class:`SnmpScanner`."""

from __future__ import annotations

from typing import Dict

from lib.scanner.snmp.client import SnmpScanner, SnmpScannerMixin


def probe_snmp_ios_config(
    host: str,
    community: str = "public",
    port: int = 161,
    timeout: float = 5.0,
) -> Dict[str, object]:
    return SnmpScanner(
        host, port, community=community, timeout=timeout
    ).probe_ios_config()


def probe_snmp_win32_users(
    host: str,
    community: str = "public",
    port: int = 161,
    timeout: float = 5.0,
    max_users: int = 40,
) -> Dict[str, object]:
    return SnmpScanner(
        host, port, community=community, timeout=timeout
    ).probe_win32_users(max_users=max_users)


__all__ = [
    "SnmpScanner",
    "SnmpScannerMixin",
    "probe_snmp_ios_config",
    "probe_snmp_win32_users",
]