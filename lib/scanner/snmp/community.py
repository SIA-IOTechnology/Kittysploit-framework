#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMP community discovery — delegates to :class:`SnmpScanner`."""

from __future__ import annotations

from typing import Any, Dict, List

from lib.scanner.snmp.client import DEFAULT_COMMUNITIES, SnmpScanner

__all__ = ["DEFAULT_COMMUNITIES", "SnmpScanner", "probe_snmp_communities"]


def probe_snmp_communities(
    host: str,
    port: int = 161,
    communities: List[str] | None = None,
    version: int = 1,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    return SnmpScanner(host, port, version=version, timeout=timeout).probe_communities(
        communities
    )