#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
KittyNet engagement overlay (local cache + optional SaaS API).

SaaS: API keys are issued by the KittySploit platform (billing / account).
Set KITTYNET_API_KEY or tailnet kittynet configure; optional KITTYNET_BASE_URL
(default https://api.kittynet.io). Local missions stay under ~/.kittysploit/kittynet/.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib import error, request

from core.engagement.util import utc_now


def kittynet_home() -> Path:
    base = Path(os.path.expanduser("~/.kittysploit/kittynet"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def config_path() -> Path:
    return kittynet_home() / "config.json"


def missions_path() -> Path:
    return kittynet_home() / "missions.json"


def load_config() -> Dict[str, Any]:
    path = config_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_config(payload: Mapping[str, Any]) -> Dict[str, Any]:
    path = config_path()
    row = dict(payload)
    row["updated_at"] = utc_now()
    path.write_text(json.dumps(row, indent=2), encoding="utf-8")
    return row


def load_missions() -> List[Dict[str, Any]]:
    path = missions_path()
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    if isinstance(data, dict) and isinstance(data.get("missions"), list):
        return [row for row in data["missions"] if isinstance(row, dict)]
    return []


def save_missions(missions: List[Dict[str, Any]]) -> None:
    payload = {"updated_at": utc_now(), "missions": missions}
    missions_path().write_text(json.dumps(payload, indent=2), encoding="utf-8")


def active_mission_id() -> str:
    cfg = load_config()
    return str(cfg.get("active_mission_id") or "").strip()


def set_active_mission(mission_id: str) -> None:
    cfg = load_config()
    cfg["active_mission_id"] = str(mission_id or "").strip()
    save_config(cfg)


def create_mission(
    name: str,
    *,
    scope_tags: Optional[List[str]] = None,
    ttl_hours: int = 72,
    notes: str = "",
) -> Dict[str, Any]:
    from datetime import datetime, timedelta, timezone

    missions = load_missions()
    mid = f"mission_{len(missions) + 1:04d}"
    expires = datetime.now(timezone.utc) + timedelta(hours=max(1, int(ttl_hours)))
    row = {
        "id": mid,
        "name": str(name or "engagement").strip() or "engagement",
        "scope_tags": list(scope_tags or ["tag:lab"]),
        "created_at": utc_now(),
        "expires_at": expires.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "notes": str(notes or "").strip(),
        "status": "active",
    }
    missions.append(row)
    save_missions(missions)
    set_active_mission(mid)
    return row


def mission_by_id(mission_id: str) -> Optional[Dict[str, Any]]:
    token = str(mission_id or "").strip()
    if not token:
        return None
    for row in load_missions():
        if str(row.get("id") or "") == token:
            return row
    return None


def active_mission() -> Optional[Dict[str, Any]]:
    mid = active_mission_id()
    if mid:
        found = mission_by_id(mid)
        if found:
            return found
    missions = [m for m in load_missions() if str(m.get("status") or "") == "active"]
    missions.sort(key=lambda m: str(m.get("created_at") or ""), reverse=True)
    return missions[0] if missions else None


def saas_configured() -> bool:
    cfg = load_config()
    key = str(cfg.get("api_key") or os.environ.get("KITTYNET_API_KEY") or "").strip()
    return bool(key)


def fetch_saas_profile() -> Dict[str, Any]:
    """Lightweight ping to KittyNet SaaS; returns plan metadata when reachable."""
    cfg = load_config()
    api_key = str(cfg.get("api_key") or os.environ.get("KITTYNET_API_KEY") or "").strip()
    if not api_key:
        return {"ok": False, "configured": False, "error": "kittynet_api_key_missing"}
    base = str(
        cfg.get("base_url")
        or os.environ.get("KITTYNET_BASE_URL")
        or "https://api.kittynet.io"
    ).rstrip("/")
    url = f"{base}/v1/tenant/profile"
    req = request.Request(
        url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": "KittySploit-Tailnet/1.0",
        },
        method="GET",
    )
    try:
        with request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except error.HTTPError as exc:
        return {"ok": False, "configured": True, "error": f"http_{exc.code}"}
    except (error.URLError, TimeoutError, OSError):
        return {"ok": False, "configured": True, "error": "kittynet_unreachable"}
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return {"ok": False, "configured": True, "error": "invalid_json"}
    if not isinstance(data, dict):
        return {"ok": False, "configured": True, "error": "invalid_json"}
    return {"ok": True, "configured": True, "profile": data}


def peer_in_mission_scope(peer: Mapping[str, Any], mission: Optional[Mapping[str, Any]]) -> bool:
    if not mission:
        return True
    tags = mission.get("scope_tags")
    if not isinstance(tags, list) or not tags:
        return True
    peer_tags = set(str(t) for t in (peer.get("tags") or []))
    wanted = set(str(t) for t in tags)
    if not wanted:
        return True
    return bool(peer_tags & wanted) or not peer_tags