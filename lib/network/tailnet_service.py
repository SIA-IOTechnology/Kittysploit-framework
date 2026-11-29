#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Unified tailnet inventory: Tailscale CLI + KittyNet mission overlay."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from core.engagement.util import utc_now
from lib.network import kittynet_client
from lib.network import tailnet_cli


def demo_inventory() -> Dict[str, Any]:
    """Illustrative lab mesh when Tailscale is unavailable (board / training)."""
    peers = [
        {
            "id": "self",
            "is_self": True,
            "online": True,
            "hostname": "operator-win",
            "dns_name": "operator-win.lab.kittynet.ts.net",
            "tailscale_ips": ["100.64.0.10"],
            "primary_ip": "100.64.0.10",
            "os": "windows",
            "tags": ["tag:operator"],
            "relay": "",
            "source": "demo",
            "in_mission_scope": True,
        },
        {
            "id": "peer-01",
            "is_self": False,
            "online": True,
            "hostname": "kali-attacker",
            "dns_name": "kali.lab.kittynet.ts.net",
            "tailscale_ips": ["100.64.0.21"],
            "primary_ip": "100.64.0.21",
            "os": "linux",
            "tags": ["tag:lab", "tag:redteam"],
            "relay": "",
            "source": "demo",
            "in_mission_scope": True,
        },
        {
            "id": "peer-02",
            "is_self": False,
            "online": True,
            "hostname": "victim-ad",
            "dns_name": "victim.lab.kittynet.ts.net",
            "tailscale_ips": ["100.64.0.55"],
            "primary_ip": "100.64.0.55",
            "os": "windows",
            "tags": ["tag:lab", "tag:target"],
            "relay": "",
            "source": "demo",
            "in_mission_scope": True,
        },
        {
            "id": "peer-03",
            "is_self": False,
            "online": False,
            "hostname": "jump-offline",
            "dns_name": "jump.lab.kittynet.ts.net",
            "tailscale_ips": ["100.64.0.88"],
            "primary_ip": "100.64.0.88",
            "os": "linux",
            "tags": ["tag:staging"],
            "relay": "derp",
            "source": "demo",
            "in_mission_scope": False,
        },
    ]
    mission = kittynet_client.active_mission() or {
        "id": "mission_demo",
        "name": "internal-lab-demo",
        "scope_tags": ["tag:lab"],
        "status": "active",
    }
    return {
        "ok": True,
        "source": "demo",
        "error": "",
        "backend": "demo",
        "demo": True,
        "version": "demo",
        "self": peers[0],
        "peers": peers,
        "peer_count": 3,
        "online_count": 2,
        "mission": mission,
        "kittynet": {"saas_configured": kittynet_client.saas_configured(), "saas_profile": None},
        "suggested_lhost": "100.64.0.10",
        "generated_at": utc_now(),
    }


def collect_inventory(*, demo: bool = False, timeout: float = 12.0) -> Dict[str, Any]:
    if demo:
        return demo_inventory()

    inv = tailnet_cli.inventory_from_cli(timeout=timeout)
    mission = kittynet_client.active_mission()
    saas_profile = None
    if kittynet_client.saas_configured():
        saas_profile = kittynet_client.fetch_saas_profile()

    if not inv.get("ok"):
        payload = demo_inventory()
        payload["fallback_reason"] = inv.get("error") or "tailscale_unavailable"
        payload["live_error"] = inv.get("error")
        return payload

    peers: List[Dict[str, Any]] = []
    for row in inv.get("peers") or []:
        if not isinstance(row, dict):
            continue
        item = dict(row)
        item["in_mission_scope"] = kittynet_client.peer_in_mission_scope(item, mission)
        peers.append(item)
    inv["peers"] = peers
    inv["mission"] = mission
    inv["kittynet"] = {
        "saas_configured": kittynet_client.saas_configured(),
        "saas_profile": saas_profile,
    }
    self_node = inv.get("self") if isinstance(inv.get("self"), dict) else None
    inv["suggested_lhost"] = str((self_node or {}).get("primary_ip") or "")
    inv["generated_at"] = utc_now()
    inv["demo"] = False
    return inv


def filter_peers(
    inventory: Mapping[str, Any],
    *,
    online_only: bool = False,
    tag: str = "",
    scope_only: bool = False,
    exclude_self: bool = False,
) -> List[Dict[str, Any]]:
    rows = [dict(p) for p in (inventory.get("peers") or []) if isinstance(p, dict)]
    tag_want = str(tag or "").strip().lower()
    out: List[Dict[str, Any]] = []
    for row in rows:
        if exclude_self and row.get("is_self"):
            continue
        if online_only and not row.get("online"):
            continue
        if scope_only and not row.get("in_mission_scope", True):
            continue
        if tag_want:
            tags = [str(t).lower() for t in (row.get("tags") or [])]
            if tag_want not in tags and tag_want.replace("tag:", "") not in [
                t.replace("tag:", "") for t in tags
            ]:
                continue
        out.append(row)
    return out


def rhosts_csv(peers: List[Mapping[str, Any]]) -> str:
    hosts: List[str] = []
    for row in peers:
        ip = str(row.get("primary_ip") or "").strip()
        if ip and ip not in hosts:
            hosts.append(ip)
        dns = str(row.get("dns_name") or "").strip().rstrip(".")
        if dns and dns not in hosts:
            hosts.append(dns)
    return " ".join(hosts)