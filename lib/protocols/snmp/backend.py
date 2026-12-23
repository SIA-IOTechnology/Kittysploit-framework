#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sync SNMP operations across pysnmp 4–6 (hlapi) and pysnmp 7 (v3arch asyncio)."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

PYSNMP_BACKEND: Optional[str] = None  # "legacy" | "v3arch"

_legacy_getCmd = _legacy_nextCmd = _legacy_setCmd = None
_legacy_SnmpEngine = _legacy_CommunityData = _legacy_UdpTransportTarget = None
_legacy_ContextData = _legacy_ObjectType = _legacy_ObjectIdentity = None
_legacy_UsmUserData = None
_legacy_auth_map: Dict[str, Any] = {}
_legacy_priv_map: Dict[str, Any] = {}


def _init_legacy() -> bool:
    global PYSNMP_BACKEND
    global _legacy_getCmd, _legacy_nextCmd, _legacy_setCmd
    global _legacy_SnmpEngine, _legacy_CommunityData, _legacy_UdpTransportTarget
    global _legacy_ContextData, _legacy_ObjectType, _legacy_ObjectIdentity
    global _legacy_UsmUserData, _legacy_auth_map, _legacy_priv_map
    try:
        from pysnmp.hlapi import (
            CommunityData,
            ContextData,
            ObjectIdentity,
            ObjectType,
            SnmpEngine,
            UdpTransportTarget,
            UsmUserData,
            getCmd,
            nextCmd,
            setCmd,
            usmAesCfb128Protocol,
            usmDESPrivProtocol,
            usmHMACMD5AuthProtocol,
            usmHMACSHAAuthProtocol,
            usmNoAuthProtocol,
            usmNoPrivProtocol,
        )
    except ImportError:
        return False

    _legacy_getCmd = getCmd
    _legacy_nextCmd = nextCmd
    _legacy_setCmd = setCmd
    _legacy_SnmpEngine = SnmpEngine
    _legacy_CommunityData = CommunityData
    _legacy_UdpTransportTarget = UdpTransportTarget
    _legacy_ContextData = ContextData
    _legacy_ObjectType = ObjectType
    _legacy_ObjectIdentity = ObjectIdentity
    _legacy_UsmUserData = UsmUserData
    _legacy_auth_map = {
        "none": usmNoAuthProtocol,
        "md5": usmHMACMD5AuthProtocol,
        "sha": usmHMACSHAAuthProtocol,
        "sha1": usmHMACSHAAuthProtocol,
    }
    _legacy_priv_map = {
        "none": usmNoPrivProtocol,
        "des": usmDESPrivProtocol,
        "aes": usmAesCfb128Protocol,
        "aes128": usmAesCfb128Protocol,
    }
    PYSNMP_BACKEND = "legacy"
    return True


def _init_v3arch() -> bool:
    global PYSNMP_BACKEND
    try:
        from pysnmp.hlapi.v3arch.asyncio import (  # noqa: F401
            CommunityData,
            ContextData,
            ObjectIdentity,
            ObjectType,
            SnmpEngine,
            UdpTransportTarget,
            UsmUserData,
            get_cmd,
            walk_cmd,
        )
        from pysnmp.hlapi.v3arch.asyncio import (  # noqa: F401
            USM_AUTH_HMAC96_MD5,
            USM_AUTH_HMAC96_SHA,
            USM_AUTH_NONE,
            USM_PRIV_CFB128_AES,
            USM_PRIV_CBC56_DES,
            USM_PRIV_NONE,
        )
    except ImportError:
        return False
    PYSNMP_BACKEND = "v3arch"
    return True


if not _init_legacy():
    _init_v3arch()


def snmp_available() -> bool:
    return PYSNMP_BACKEND is not None


@dataclass
class SnmpAuth:
    version: int  # 0=v1, 1=v2c, 3=v3
    community: str = "public"
    username: str = ""
    auth_key: str = ""
    priv_key: str = ""
    auth_protocol: str = "sha"
    priv_protocol: str = "aes128"


def _pretty_value(val: Any) -> Any:
    try:
        if hasattr(val, "prettyPrint"):
            return val.prettyPrint()
    except Exception:
        pass
    return val


def _build_legacy_auth(auth: SnmpAuth):
    if auth.version == 3:
        user = auth.username or "user"
        auth_proto = _legacy_auth_map.get((auth.auth_protocol or "none").lower(), _legacy_auth_map["sha"])
        priv_proto = _legacy_priv_map.get((auth.priv_protocol or "none").lower(), _legacy_priv_map["aes128"])
        if not auth.auth_key and not auth.priv_key:
            return _legacy_UsmUserData(user, authProtocol=auth_proto, privProtocol=priv_proto)
        if auth.auth_key and not auth.priv_key:
            return _legacy_UsmUserData(
                user,
                auth.auth_key,
                authProtocol=auth_proto,
                privProtocol=_legacy_priv_map["none"],
            )
        return _legacy_UsmUserData(user, auth.auth_key, auth.priv_key, auth_proto, priv_proto)
    mp_model = 0 if auth.version == 0 else 1
    return _legacy_CommunityData(auth.community, mpModel=mp_model)


async def _v3arch_get(
    host: str,
    port: int,
    oid: str,
    auth: SnmpAuth,
    timeout: float,
    retries: int,
) -> Optional[Any]:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        UsmUserData,
        get_cmd,
        USM_AUTH_HMAC96_MD5,
        USM_AUTH_HMAC96_SHA,
        USM_AUTH_NONE,
        USM_PRIV_CFB128_AES,
        USM_PRIV_CBC56_DES,
        USM_PRIV_NONE,
    )

    auth_map = {
        "none": USM_AUTH_NONE,
        "md5": USM_AUTH_HMAC96_MD5,
        "sha": USM_AUTH_HMAC96_SHA,
        "sha1": USM_AUTH_HMAC96_SHA,
    }
    priv_map = {
        "none": USM_PRIV_NONE,
        "des": USM_PRIV_CBC56_DES,
        "aes": USM_PRIV_CFB128_AES,
        "aes128": USM_PRIV_CFB128_AES,
    }

    if auth.version == 3:
        user = auth.username or "user"
        ap = auth_map.get((auth.auth_protocol or "none").lower(), USM_AUTH_HMAC96_SHA)
        pp = priv_map.get((auth.priv_protocol or "none").lower(), USM_PRIV_CFB128_AES)
        if not auth.auth_key and not auth.priv_key:
            auth_data = UsmUserData(user, authProtocol=ap, privProtocol=pp)
        elif auth.auth_key and not auth.priv_key:
            auth_data = UsmUserData(user, auth.auth_key, authProtocol=ap, privProtocol=USM_PRIV_NONE)
        else:
            auth_data = UsmUserData(user, auth.auth_key, auth.priv_key, ap, pp)
    else:
        mp_model = 0 if auth.version == 0 else 1
        auth_data = CommunityData(auth.community, mpModel=mp_model)

    transport = await UdpTransportTarget.create((host, int(port)), timeout=timeout, retries=retries)
    engine = SnmpEngine()
    error_indication, error_status, _error_index, var_binds = await get_cmd(
        engine,
        auth_data,
        transport,
        ContextData(),
        ObjectType(ObjectIdentity(oid)),
    )
    if error_indication or error_status:
        return None
    for _name, val in var_binds:
        return _pretty_value(val)
    return None


async def _v3arch_walk(
    host: str,
    port: int,
    oid: str,
    auth: SnmpAuth,
    timeout: float,
    retries: int,
    max_results: int,
) -> Dict[str, Any]:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        UsmUserData,
        walk_cmd,
        USM_AUTH_HMAC96_MD5,
        USM_AUTH_HMAC96_SHA,
        USM_AUTH_NONE,
        USM_PRIV_CFB128_AES,
        USM_PRIV_CBC56_DES,
        USM_PRIV_NONE,
    )

    auth_map = {
        "none": USM_AUTH_NONE,
        "md5": USM_AUTH_HMAC96_MD5,
        "sha": USM_AUTH_HMAC96_SHA,
        "sha1": USM_AUTH_HMAC96_SHA,
    }
    priv_map = {
        "none": USM_PRIV_NONE,
        "des": USM_PRIV_CBC56_DES,
        "aes": USM_PRIV_CFB128_AES,
        "aes128": USM_PRIV_CFB128_AES,
    }

    if auth.version == 3:
        user = auth.username or "user"
        ap = auth_map.get((auth.auth_protocol or "none").lower(), USM_AUTH_HMAC96_SHA)
        pp = priv_map.get((auth.priv_protocol or "none").lower(), USM_PRIV_CFB128_AES)
        if not auth.auth_key and not auth.priv_key:
            auth_data = UsmUserData(user, authProtocol=ap, privProtocol=pp)
        elif auth.auth_key and not auth.priv_key:
            auth_data = UsmUserData(user, auth.auth_key, authProtocol=ap, privProtocol=USM_PRIV_NONE)
        else:
            auth_data = UsmUserData(user, auth.auth_key, auth.priv_key, ap, pp)
    else:
        mp_model = 0 if auth.version == 0 else 1
        auth_data = CommunityData(auth.community, mpModel=mp_model)

    transport = await UdpTransportTarget.create((host, int(port)), timeout=timeout, retries=retries)
    engine = SnmpEngine()
    results: Dict[str, Any] = {}
    async for error_indication, error_status, _error_index, var_binds in walk_cmd(
        engine,
        auth_data,
        transport,
        ContextData(),
        ObjectType(ObjectIdentity(oid)),
    ):
        if error_indication or error_status:
            break
        for name, val in var_binds:
            name_s = name.prettyPrint()
            if not name_s.startswith(oid):
                return results
            results[name_s] = _pretty_value(val)
            if len(results) >= max_results:
                return results
    return results


def _legacy_get(
    engine,
    host: str,
    port: int,
    oid: str,
    auth: SnmpAuth,
    timeout: float,
    retries: int,
) -> Optional[Any]:
    auth_data = _build_legacy_auth(auth)
    iterator = _legacy_getCmd(
        engine,
        auth_data,
        _legacy_UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
        _legacy_ContextData(),
        _legacy_ObjectType(_legacy_ObjectIdentity(oid)),
    )
    error_indication, error_status, _error_index, var_binds = next(iterator)
    if error_indication or error_status:
        return None
    for _name, val in var_binds:
        return _pretty_value(val)
    return None


def _legacy_walk(
    engine,
    host: str,
    port: int,
    oid: str,
    auth: SnmpAuth,
    timeout: float,
    retries: int,
    max_results: int,
) -> Dict[str, Any]:
    auth_data = _build_legacy_auth(auth)
    results: Dict[str, Any] = {}
    iterator = _legacy_nextCmd(
        engine,
        auth_data,
        _legacy_UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
        _legacy_ContextData(),
        _legacy_ObjectType(_legacy_ObjectIdentity(oid)),
        lexicographicMode=False,
        maxRows=max_results,
    )
    for error_indication, error_status, _error_index, var_binds in iterator:
        if error_indication or error_status:
            break
        for name, val in var_binds:
            name_s = name.prettyPrint()
            if not name_s.startswith(oid):
                return results
            results[name_s] = _pretty_value(val)
    return results


def snmp_get(
    host: str,
    port: int,
    oid: str,
    auth: SnmpAuth,
    timeout: float = 5.0,
    retries: int = 1,
    engine: Any = None,
) -> Optional[Any]:
    if not snmp_available():
        raise ImportError("pysnmp is unavailable (install pysnmp)")

    if PYSNMP_BACKEND == "v3arch":
        return asyncio.run(_v3arch_get(host, port, oid, auth, timeout, retries))

    eng = engine or _legacy_SnmpEngine()
    return _legacy_get(eng, host, port, oid, auth, timeout, retries)


async def _v3arch_set(
    host: str,
    port: int,
    oid: str,
    value: str,
    auth: SnmpAuth,
    timeout: float,
    retries: int,
) -> Dict[str, Any]:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        UsmUserData,
        set_cmd,
        USM_AUTH_HMAC96_MD5,
        USM_AUTH_HMAC96_SHA,
        USM_AUTH_NONE,
        USM_PRIV_CFB128_AES,
        USM_PRIV_CBC56_DES,
        USM_PRIV_NONE,
    )

    auth_map = {
        "none": USM_AUTH_NONE,
        "md5": USM_AUTH_HMAC96_MD5,
        "sha": USM_AUTH_HMAC96_SHA,
        "sha1": USM_AUTH_HMAC96_SHA,
    }
    priv_map = {
        "none": USM_PRIV_NONE,
        "des": USM_PRIV_CBC56_DES,
        "aes": USM_PRIV_CFB128_AES,
        "aes128": USM_PRIV_CFB128_AES,
    }

    if auth.version == 3:
        user = auth.username or "user"
        ap = auth_map.get((auth.auth_protocol or "none").lower(), USM_AUTH_HMAC96_SHA)
        pp = priv_map.get((auth.priv_protocol or "none").lower(), USM_PRIV_CFB128_AES)
        if not auth.auth_key and not auth.priv_key:
            auth_data = UsmUserData(user, authProtocol=ap, privProtocol=pp)
        elif auth.auth_key and not auth.priv_key:
            auth_data = UsmUserData(user, auth.auth_key, authProtocol=ap, privProtocol=USM_PRIV_NONE)
        else:
            auth_data = UsmUserData(user, auth.auth_key, auth.priv_key, ap, pp)
    else:
        mp_model = 0 if auth.version == 0 else 1
        auth_data = CommunityData(auth.community, mpModel=mp_model)

    transport = await UdpTransportTarget.create((host, int(port)), timeout=timeout, retries=retries)
    engine = SnmpEngine()
    error_indication, error_status, error_index, _var_binds = await set_cmd(
        engine,
        auth_data,
        transport,
        ContextData(),
        ObjectType(ObjectIdentity(oid), str(value)),
    )
    ok = not error_indication
    if ok:
        try:
            ok = int(error_status) == 0
        except (TypeError, ValueError):
            ok = str(error_status) in ("0", "noError", "None", "")
    return {
        "success": ok,
        "error_indication": str(error_indication or ""),
        "error_status": str(error_status or ""),
        "error_index": int(error_index or 0),
    }


def _legacy_set(
    engine,
    host: str,
    port: int,
    oid: str,
    value: str,
    auth: SnmpAuth,
    timeout: float,
    retries: int,
) -> Dict[str, Any]:
    from pysnmp.hlapi import OctetString

    auth_data = _build_legacy_auth(auth)
    iterator = _legacy_setCmd(
        engine,
        auth_data,
        _legacy_UdpTransportTarget((host, int(port)), timeout=timeout, retries=retries),
        _legacy_ContextData(),
        _legacy_ObjectType(_legacy_ObjectIdentity(oid), OctetString(str(value))),
    )
    error_indication, error_status, error_index, _var_binds = next(iterator)
    ok = not error_indication
    if ok:
        try:
            ok = int(error_status) == 0
        except (TypeError, ValueError):
            ok = str(error_status) in ("0", "noError")
    return {
        "success": ok,
        "error_indication": str(error_indication or ""),
        "error_status": str(error_status or ""),
        "error_index": int(error_index or 0),
    }


def snmp_set(
    host: str,
    port: int,
    oid: str,
    value: str,
    auth: SnmpAuth,
    timeout: float = 5.0,
    retries: int = 1,
    engine: Any = None,
) -> Dict[str, Any]:
    if not snmp_available():
        raise ImportError("pysnmp is unavailable (install pysnmp)")

    if PYSNMP_BACKEND == "v3arch":
        return asyncio.run(_v3arch_set(host, port, oid, value, auth, timeout, retries))

    eng = engine or _legacy_SnmpEngine()
    return _legacy_set(eng, host, port, oid, value, auth, timeout, retries)


def snmp_walk(
    host: str,
    port: int,
    oid: str,
    auth: SnmpAuth,
    timeout: float = 5.0,
    retries: int = 1,
    max_results: int = 100,
    engine: Any = None,
) -> Dict[str, Any]:
    if not snmp_available():
        raise ImportError("pysnmp is unavailable (install pysnmp)")

    if PYSNMP_BACKEND == "v3arch":
        return asyncio.run(
            _v3arch_walk(host, port, oid, auth, timeout, retries, max_results)
        )

    eng = engine or _legacy_SnmpEngine()
    return _legacy_walk(eng, host, port, oid, auth, timeout, retries, max_results)


def test_credential(
    host: str,
    port: int,
    auth: SnmpAuth,
    timeout: float = 5.0,
    retries: int = 0,
) -> bool:
    """Return True when sysDescr.0 is readable with the given auth."""
    val = snmp_get(host, port, "1.3.6.1.2.1.1.1.0", auth, timeout=timeout, retries=retries)
    return val is not None and str(val) not in ("None", "")