#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Relay client helpers (operator + agent side)."""

from __future__ import annotations

import socket
from typing import Callable, Optional, Union

from lib.relay.crypto_stream import SecureRelayStream, wrap_secure_stream
from lib.relay.cloud_auth import build_auth_line
from lib.relay.p2p_relay_core import (
    PROTOCOL_VERSION,
    PROTOCOL_VERSION_V2,
    PROTOCOL_VERSION_V3,
    ROLE_AGENT,
    ROLE_OPERATOR,
    perform_handshake,
    read_line,
)

SocketLike = Union[socket.socket, SecureRelayStream]


def connect_relay_peer(
    relay_host: str,
    relay_port: int,
    role: str,
    token: str,
    *,
    timeout: float = 120.0,
    encrypt: bool = True,
    psk: str = "",
    keepalive_interval: float = 30.0,
    keepalive_timeout: float = 90.0,
    protocol_version: str = PROTOCOL_VERSION_V2,
    cloud_api_key: str = "",
    on_disconnect: Optional[Callable[[], None]] = None,
) -> SocketLike:
    """Connect to KittyRelay, perform handshake, optionally wrap E2E encryption."""
    sock = socket.create_connection((relay_host, int(relay_port)), timeout=timeout)
    try:
        role_upper = str(role).strip().upper()
        api_key = str(cloud_api_key or "").strip()
        if api_key and role_upper == ROLE_OPERATOR:
            from lib.relay.p2p_relay_core import build_handshake as _build_hs

            sock.sendall(
                _build_hs(role, token, version=PROTOCOL_VERSION_V3)
            )
            sock.sendall(build_auth_line(api_key, role_upper, token))
            line = read_line(sock, timeout=timeout)
            if not line.startswith("KSRL:OK"):
                detail = (
                    line[len("KSRL:ERR:") :] if line.startswith("KSRL:ERR:") else line
                )
                raise ValueError(detail or "relay cloud auth rejected")
        else:
            perform_handshake(sock, role, token, timeout=timeout, version=protocol_version)
    except Exception:
        sock.close()
        raise
    sock.settimeout(None)
    if encrypt:
        return wrap_secure_stream(
            sock,
            token,
            psk=psk,
            keepalive_interval=keepalive_interval,
            keepalive_timeout=keepalive_timeout,
            on_disconnect=on_disconnect,
        )
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    return sock


def connect_operator(
    relay_host: str,
    relay_port: int,
    token: str,
    timeout: float = 120.0,
    *,
    encrypt: bool = True,
    psk: str = "",
    keepalive_interval: float = 30.0,
    keepalive_timeout: float = 90.0,
    cloud_api_key: str = "",
    on_disconnect: Optional[Callable[[], None]] = None,
) -> SocketLike:
    return connect_relay_peer(
        relay_host,
        relay_port,
        ROLE_OPERATOR,
        token,
        timeout=timeout,
        encrypt=encrypt,
        psk=psk,
        keepalive_interval=keepalive_interval,
        keepalive_timeout=keepalive_timeout,
        cloud_api_key=cloud_api_key,
        on_disconnect=on_disconnect,
    )


def connect_agent(
    relay_host: str,
    relay_port: int,
    token: str,
    timeout: float = 30.0,
    *,
    encrypt: bool = True,
    psk: str = "",
    keepalive_interval: float = 30.0,
    keepalive_timeout: float = 90.0,
) -> SocketLike:
    return connect_relay_peer(
        relay_host,
        relay_port,
        ROLE_AGENT,
        token,
        timeout=timeout,
        encrypt=encrypt,
        psk=psk,
        keepalive_interval=keepalive_interval,
        keepalive_timeout=keepalive_timeout,
    )
