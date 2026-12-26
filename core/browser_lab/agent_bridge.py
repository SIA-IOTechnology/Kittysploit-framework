#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Wire mission bundles into autonomous agent campaigns."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from core.browser_lab.mission_bundle import load_bundle


def bundle_flow_to_proxy_row(row: Dict[str, Any]) -> Dict[str, Any]:
    url = str(row.get("url") or "").strip()
    method = str(row.get("method") or "GET").upper()
    status = row.get("status")
    return {
        "id": row.get("id"),
        "url": url,
        "method": method,
        "status_code": status,
        "request": {"url": url, "method": method},
        "response": {"status_code": status},
    }


def normalize_bundle_flows(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in bundle.get("flows") or []:
        if isinstance(row, dict) and row.get("url"):
            out.append(bundle_flow_to_proxy_row(row))
    return out


def seed_url_from_bundle(bundle: Dict[str, Any]) -> str:
    seed = str(bundle.get("seed_url") or "").strip()
    if seed:
        return seed
    flows = normalize_bundle_flows(bundle)
    if flows:
        return str(flows[0].get("url") or "")
    return ""


def apply_mission_bundle_to_knowledge_base(
    knowledge_base: Dict[str, Any],
    bundle: Dict[str, Any],
) -> Dict[str, Any]:
    kb = dict(knowledge_base or {})
    flows = normalize_bundle_flows(bundle)
    kb["mission_bundle"] = {
        "label": bundle.get("label") or "",
        "created_at": bundle.get("created_at") or "",
        "workspace": bundle.get("workspace") or "",
        "proxy_url": bundle.get("proxy_url") or "",
        "flow_count": len(flows),
    }
    kb["mission_bundle_flows"] = flows
    kb["risk_signals"] = sorted(
        set(kb.get("risk_signals") or [])
        | {"mission-bundle", "kittybrowser-replay"}
    )

    endpoints = set(kb.get("discovered_endpoints") or [])
    for row in flows:
        url = str(row.get("url") or "")
        if not url:
            continue
        try:
            parsed = urlparse(url)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            endpoints.add(path)
        except Exception:
            continue
    kb["discovered_endpoints"] = sorted(endpoints)[:300]
    kb["tech_hints"] = sorted(set(kb.get("tech_hints") or []) | {"kittybrowser"})
    return kb


def load_mission_bundle_path(path: str) -> Dict[str, Any]:
    return load_bundle(Path(path))


def target_from_bundle_or_fallback(bundle: Dict[str, Any], fallback: str = "") -> str:
    seed = seed_url_from_bundle(bundle)
    return seed or str(fallback or "").strip()