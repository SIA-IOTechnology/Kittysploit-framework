#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
KittyMesh — compact OOB tokens + relay settings for KittyRelay-backed listeners.

Token format: ks1.<base64url(JSON)>
  {"v":1,"h":"host","p":9000,"t":"room","e":1,"k":"optional-psk"}
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Optional

from lib.network import kittyrelay_client
from lib.relay.cloud_auth import cloud_room_token, split_cloud_room

TOKEN_PREFIX = "ks1"


@dataclass(frozen=True)
class MeshSettings:
    relay_host: str
    relay_port: int
    relay_token: str
    relay_psk: str
    encrypt: bool
    keepalive_interval: int
    saas_endpoint: bool


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(token: str) -> bytes:
    pad = "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(token + pad)


def encode_mesh_token(
    settings: MeshSettings,
    *,
    include_psk: bool = False,
) -> str:
    payload: Dict[str, Any] = {
        "v": 1,
        "h": settings.relay_host,
        "p": int(settings.relay_port),
        "t": settings.relay_token,
        "e": 1 if settings.encrypt else 0,
    }
    if include_psk and settings.relay_psk:
        payload["k"] = settings.relay_psk
    if settings.saas_endpoint:
        payload["s"] = 1
    blob = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return f"{TOKEN_PREFIX}.{_b64url_encode(blob)}"


def decode_mesh_token(mesh_token: str) -> MeshSettings:
    raw = str(mesh_token or "").strip()
    if not raw:
        raise ValueError("mesh_token is empty")
    if raw.lower().startswith(f"{TOKEN_PREFIX}."):
        raw = raw.split(".", 1)[1]
    try:
        data = json.loads(_b64url_decode(raw).decode("utf-8"))
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"invalid kitty mesh token: {exc}") from exc
    if not isinstance(data, dict) or int(data.get("v") or 0) != 1:
        raise ValueError("unsupported mesh token version")
    host = str(data.get("h") or "").strip()
    if not host:
        raise ValueError("mesh token missing host")
    try:
        port = int(data.get("p") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("mesh token missing port") from exc
    room = str(data.get("t") or "").strip()
    if not room:
        raise ValueError("mesh token missing room")
    psk = str(data.get("k") or "")
    encrypt = bool(int(data.get("e") if data.get("e") is not None else 1))
    saas = bool(int(data.get("s") or 0))
    return MeshSettings(
        relay_host=host,
        relay_port=port,
        relay_token=room,
        relay_psk=psk,
        encrypt=encrypt,
        keepalive_interval=30,
        saas_endpoint=saas,
    )


def default_room_token() -> str:
    return f"km-{secrets.token_hex(4)}"


def resolve_mesh_settings(
    *,
    mesh_token: str = "",
    use_saas: bool = False,
    relay_host: str = "127.0.0.1",
    relay_port: int = 9000,
    relay_token: str = "",
    relay_psk: str = "",
    encrypt: bool = True,
    keepalive_interval: int = 30,
) -> tuple[MeshSettings, Optional[str], str]:
    """
    Merge mesh_token, explicit options, and optional SaaS endpoint.

    Returns (settings, warning_message, cloud_api_key for KSRL v3 operator auth).
    """
    warning: Optional[str] = None
    cloud_api_key = ""
    host = str(relay_host or "127.0.0.1").strip() or "127.0.0.1"
    port = int(relay_port or 9000)
    token = str(relay_token or "").strip()
    psk = str(relay_psk or "")
    ka = int(keepalive_interval or 0)
    enc = bool(encrypt)
    saas_flag = False
    tenant_slug = ""

    mesh_raw = str(mesh_token or "").strip()
    if mesh_raw:
        decoded = decode_mesh_token(mesh_raw)
        host = decoded.relay_host
        port = decoded.relay_port
        token = decoded.relay_token
        if decoded.relay_psk:
            psk = decoded.relay_psk
        enc = decoded.encrypt
        if decoded.keepalive_interval:
            ka = decoded.keepalive_interval
        saas_flag = decoded.saas_endpoint

    if bool(use_saas):
        ep = kittyrelay_client.fetch_relay_endpoint()
        if ep.get("ok"):
            host = str(ep["host"])
            port = int(ep["port"])
            saas_flag = True
            cloud_api_key = kittyrelay_client.api_key()
            tenant_slug = str(ep.get("tenant_slug") or "").strip()
            if tenant_slug and token and not split_cloud_room(token):
                short = token if not token.startswith("kn_") else ""
                if not short:
                    short = secrets.token_urlsafe(10).replace("-", "_")
                token = cloud_room_token(tenant_slug, short)
        else:
            err = str(ep.get("error") or "saas_unavailable")
            warning = (
                f"KittyRelay Cloud unavailable ({err}). "
                "Self-host: kittyrelay --port 9000, or run services/kittyrelay_cloud locally."
            )

    if not token:
        if tenant_slug:
            token = cloud_room_token(tenant_slug, secrets.token_urlsafe(10))
        else:
            token = default_room_token()

    settings = MeshSettings(
        relay_host=host,
        relay_port=port,
        relay_token=token,
        relay_psk=psk,
        encrypt=enc,
        keepalive_interval=ka,
        saas_endpoint=saas_flag,
    )
    return settings, warning, cloud_api_key