#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Mission bundle v1 — proxy flows + browser state for replay and agents."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


BUNDLE_VERSION = 1


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _flow_rows_from_kittyproxy(limit: int = 500) -> List[Dict[str, Any]]:
    try:
        from kittyproxy.flow_manager import flow_manager
    except ImportError:
        return []

    rows: List[Dict[str, Any]] = []
    for flow in list(flow_manager.get_flows())[:limit]:
        if not isinstance(flow, dict):
            continue
        req = flow.get("request") or {}
        res = flow.get("response") or {}
        rows.append(
            {
                "id": flow.get("id"),
                "method": (req.get("method") or "GET").upper(),
                "url": req.get("url") or req.get("path") or "",
                "status": res.get("status_code") or res.get("status"),
                "timestamp": flow.get("timestamp") or flow.get("created_at"),
            }
        )
    return [r for r in rows if r.get("url")]


def build_mission_bundle(
    *,
    workspace: str,
    seed_url: str = "",
    label: str = "",
    proxy_url: Optional[str] = None,
    storage_state: Optional[Dict[str, Any]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    flows = _flow_rows_from_kittyproxy()
    if not seed_url and flows:
        seed_url = str(flows[0].get("url") or "")

    bundle: Dict[str, Any] = {
        "version": BUNDLE_VERSION,
        "kind": "kittybrowser.mission_bundle",
        "created_at": _utc_now(),
        "label": label or "",
        "workspace": workspace,
        "seed_url": seed_url,
        "proxy_url": proxy_url or "",
        "flows": flows,
        "storage_state": storage_state,
        "meta": dict(extra or {}),
    }
    return bundle


def save_bundle(path: Path, bundle: Dict[str, Any]) -> Path:
    path = path.expanduser()
    if path.suffix.lower() not in (".json",):
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def load_bundle(path: Path) -> Dict[str, Any]:
    path = path.expanduser()
    data = json.loads(path.read_text(encoding="utf-8"))
    if int(data.get("version") or 0) != BUNDLE_VERSION:
        raise ValueError(f"Unsupported bundle version: {data.get('version')}")
    return data


def replay_urls(bundle: Dict[str, Any], *, strict: bool = False) -> List[str]:
    """Ordered unique URLs to visit for a simple replay pass."""
    seen: set[str] = set()
    ordered: List[str] = []
    seed = str(bundle.get("seed_url") or "").strip()
    if seed:
        seen.add(seed)
        ordered.append(seed)

    for row in bundle.get("flows") or []:
        if not isinstance(row, dict):
            continue
        method = str(row.get("method") or "GET").upper()
        url = str(row.get("url") or "").strip()
        if not url or url in seen:
            continue
        if strict and method != "GET":
            continue
        seen.add(url)
        ordered.append(url)
    return ordered