#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Parse local Tailscale CLI status (tailscale status --json)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Tuple


def tailscale_binary() -> Optional[str]:
    path = shutil.which("tailscale")
    if path:
        return path
    for candidate in (
        r"C:\Program Files\Tailscale\tailscale.exe",
        r"C:\Program Files (x86)\Tailscale\tailscale.exe",
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


def fetch_tailscale_status_json(*, timeout: float = 12.0) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return (payload, error_message). error_message is empty on success."""
    binary = tailscale_binary()
    if not binary:
        return None, "tailscale_cli_missing"
    try:
        proc = subprocess.run(
            [binary, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, "tailscale_status_failed"
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        if "needs login" in err.lower() or "logged out" in err.lower():
            return None, "tailscale_not_logged_in"
        return None, err or "tailscale_status_failed"
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return None, "tailscale_json_invalid"
    if not isinstance(payload, dict):
        return None, "tailscale_json_invalid"
    return payload, ""


def _primary_ip(ips: Any) -> str:
    if not isinstance(ips, list):
        return ""
    for item in ips:
        text = str(item or "").strip()
        if text:
            return text
    return ""


def _tags(peer: Mapping[str, Any]) -> List[str]:
    raw = peer.get("Tags")
    if not isinstance(raw, list):
        return []
    return [str(t).strip() for t in raw if str(t).strip()]


def normalize_peer(node_id: str, peer: Mapping[str, Any], *, is_self: bool = False) -> Dict[str, Any]:
    ips = peer.get("TailscaleIPs") or peer.get("TailscaleIP") or []
    dns = str(peer.get("DNSName") or "").strip().rstrip(".")
    host = str(peer.get("HostName") or peer.get("MachineName") or dns or node_id).strip()
    return {
        "id": str(node_id),
        "is_self": bool(is_self),
        "online": bool(peer.get("Online")),
        "hostname": host,
        "dns_name": dns,
        "tailscale_ips": list(ips) if isinstance(ips, list) else [],
        "primary_ip": _primary_ip(ips),
        "os": str(peer.get("OS") or peer.get("GoOS") or "").strip(),
        "tags": _tags(peer),
        "relay": str(peer.get("Relay") or ""),
        "source": "tailscale_cli",
    }


def peers_from_status(status: Mapping[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    self_row = status.get("Self")
    if isinstance(self_row, dict):
        rows.append(normalize_peer("self", self_row, is_self=True))
    peer_map = status.get("Peer")
    if isinstance(peer_map, dict):
        for node_id, peer in peer_map.items():
            if isinstance(peer, dict):
                rows.append(normalize_peer(str(node_id), peer, is_self=False))
    rows.sort(key=lambda r: (not r.get("is_self"), not r.get("online"), r.get("hostname") or ""))
    return rows


def inventory_from_cli(*, timeout: float = 12.0) -> Dict[str, Any]:
    status, err = fetch_tailscale_status_json(timeout=timeout)
    if status is None:
        return {
            "ok": False,
            "source": "tailscale_cli",
            "error": err,
            "self": None,
            "peers": [],
            "backend": "local_cli",
        }
    peers = peers_from_status(status)
    self_node = next((p for p in peers if p.get("is_self")), None)
    return {
        "ok": True,
        "source": "tailscale_cli",
        "error": "",
        "backend": "local_cli",
        "version": str(status.get("Version") or ""),
        "self": self_node,
        "peers": peers,
        "peer_count": len([p for p in peers if not p.get("is_self")]),
        "online_count": len([p for p in peers if p.get("online") and not p.get("is_self")]),
    }