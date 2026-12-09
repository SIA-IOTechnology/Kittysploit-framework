#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
KittyRelay cloud / KittyNet tenant relay endpoint (optional SaaS).

KittyRelay Cloud access is granted by the KittySploit platform (kn_live_… API keys).
Uses the same key as KittyNet (tailnet kittynet configure / KITTYNET_API_KEY).
Fallback: self-hosted kittyrelay when cloud is unreachable.
"""

from __future__ import annotations

import json
import os
import socket
from typing import Any, Dict
from urllib import error, request

from lib.network import kittynet_client

DEFAULT_RELAY_HOST = "relay.kittynet.io"
DEFAULT_RELAY_PORT = 4433


def saas_configured() -> bool:
    return kittynet_client.saas_configured()


def _api_base() -> str:
    cfg = kittynet_client.load_config()
    return str(
        cfg.get("base_url")
        or os.environ.get("KITTYNET_BASE_URL")
        or "https://api.kittynet.io"
    ).rstrip("/")


def api_key() -> str:
    cfg = kittynet_client.load_config()
    return str(cfg.get("api_key") or os.environ.get("KITTYNET_API_KEY") or "").strip()


def fetch_relay_endpoint(*, timeout: float = 8.0) -> Dict[str, Any]:
    """
    Resolve managed relay host/port for the current tenant.

    Returns dict with keys: ok, configured, host, port, plan, tenant_slug, room_prefix, error, source.
    """
    key = api_key()
    if not key:
        return {
            "ok": False,
            "configured": False,
            "error": "kittynet_api_key_missing",
            "source": "none",
        }
    url = f"{_api_base()}/v1/relay/endpoint"
    req = request.Request(
        url,
        headers={
            "Authorization": f"Bearer {key}",
            "Accept": "application/json",
            "User-Agent": "KittySploit-KittyMesh/1.0",
        },
        method="GET",
    )
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except error.HTTPError as exc:
        return {"ok": False, "configured": True, "error": f"http_{exc.code}", "source": "api"}
    except (error.URLError, TimeoutError, OSError):
        return {"ok": False, "configured": True, "error": "kittynet_unreachable", "source": "api"}

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return {"ok": False, "configured": True, "error": "invalid_json", "source": "api"}
    if not isinstance(data, dict):
        return {"ok": False, "configured": True, "error": "invalid_json", "source": "api"}

    host = str(data.get("host") or DEFAULT_RELAY_HOST).strip()
    try:
        port = int(data.get("port") or DEFAULT_RELAY_PORT)
    except (TypeError, ValueError):
        port = DEFAULT_RELAY_PORT
    plan = str(data.get("plan") or data.get("tier") or "unknown").strip()
    return {
        "ok": True,
        "configured": True,
        "host": host,
        "port": port,
        "plan": plan,
        "tenant_slug": str(data.get("tenant_slug") or "").strip(),
        "room_prefix": str(data.get("room_prefix") or "").strip(),
        "tenant_id": str(data.get("tenant_id") or "").strip(),
        "source": "api",
        "profile": data,
    }


def probe_tcp(host: str, port: int, timeout: float = 4.0) -> Dict[str, Any]:
    try:
        with socket.create_connection((str(host), int(port)), timeout=timeout):
            return {"ok": True, "host": host, "port": int(port)}
    except OSError as exc:
        return {"ok": False, "host": host, "port": int(port), "error": str(exc)}