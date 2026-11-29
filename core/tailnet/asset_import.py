#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from core.engagement.asset_store import MissionAssetStore
from core.engagement.util import stable_id, utc_now


def _resolve_asset_store(framework: Any, workspace: Optional[str]) -> MissionAssetStore:
    ws = workspace or "default"
    try:
        if hasattr(framework, "workspace_manager"):
            current = framework.workspace_manager.get_current_workspace()
            if current and not workspace:
                ws = getattr(current, "name", None) or getattr(current, "id", None) or ws
    except Exception:
        pass
    try:
        from core.mission_board.catalog import MissionCatalog

        paths = MissionCatalog(framework).workspace_paths(str(ws))
        return MissionAssetStore.open(paths)
    except Exception:
        return MissionAssetStore.open(type("P", (), {"memory_dir": None})())


def import_peers_to_assets(
    framework: Any,
    peers: List[Mapping[str, Any]],
    *,
    workspace: Optional[str] = None,
) -> Dict[str, Any]:
    store = _resolve_asset_store(framework, workspace)

    created: List[str] = []
    for row in peers:
        if row.get("is_self"):
            continue
        host = str(row.get("primary_ip") or row.get("dns_name") or row.get("hostname") or "").strip()
        if not host:
            continue
        asset_id = stable_id("tailnet", host, prefix="host")
        store.upsert_asset({
            "id": asset_id,
            "kind": "tailnet_host",
            "label": str(row.get("hostname") or host),
            "parent_id": None,
            "dedup_key": host,
            "metadata": {
                "tailscale_ips": row.get("tailscale_ips") or [],
                "dns_name": row.get("dns_name"),
                "tags": row.get("tags") or [],
                "online": row.get("online"),
                "os": row.get("os"),
                "in_mission_scope": row.get("in_mission_scope", True),
                "imported_at": utc_now(),
            },
        })
        created.append(asset_id)
    store.save()
    return {"ok": True, "created": created, "count": len(created)}


def apply_rhosts_to_module(framework: Any, csv_hosts: str) -> bool:
    mod = getattr(framework, "current_module", None)
    if mod is None:
        return False
    if hasattr(mod, "RHOSTS"):
        mod.RHOSTS = csv_hosts
        return True
    if hasattr(mod, "rhosts"):
        mod.rhosts = csv_hosts
        return True
    for name in ("RHOST", "rhost", "target"):
        if hasattr(mod, name):
            first = (csv_hosts or "").split()[0:1]
            if first:
                setattr(mod, name, first[0])
                return True
    return False