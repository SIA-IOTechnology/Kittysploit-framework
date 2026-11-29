#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Workspace-level asset graph and coverage index (JSON)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Sequence
from urllib.parse import urlparse

from core.engagement.util import save_json, stable_id, utc_now
from core.schemas import SCHEMA_VERSION
from core.schemas.validation import SchemaValidationError, jsonschema_available, validate_instance


def _normalize_host(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        return (parsed.hostname or "").lower()
    return text.split("/", 1)[0].split(":", 1)[0]


def _endpoint_dedup_key(base_url: str, path: str) -> str:
    host = _normalize_host(base_url)
    route = str(path or "/").strip()
    if not route.startswith("/"):
        route = f"/{route}"
    return f"{host}|{route}"


class MissionAssetStore:
    """Persists ``assets.json`` under the agent workspace memory directory."""

    FILENAME = "assets.json"

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.document: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "assets": {},
            "coverage": {},
        }
        self.load()

    @classmethod
    def open(cls, paths: Any) -> "MissionAssetStore":
        memory = getattr(paths, "memory_dir", None)
        if memory is None:
            memory = Path(os.path.expanduser("~/.kittysploit/agent/default/memory"))
        return cls(Path(memory) / cls.FILENAME)

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(payload, dict):
            return
        if isinstance(payload.get("assets"), dict):
            self.document["assets"] = payload["assets"]
        if isinstance(payload.get("coverage"), dict):
            self.document["coverage"] = payload["coverage"]

    def save(self) -> None:
        if jsonschema_available():
            validate_instance("mission_assets", self.document)
        save_json(self.path, self.document)

    def upsert_asset(self, record: Mapping[str, Any]) -> Dict[str, Any]:
        row = dict(record)
        asset_id = str(row.get("id") or "")
        if not asset_id:
            raise ValueError("asset record requires id")
        row.setdefault("schema_version", SCHEMA_VERSION)
        self.document.setdefault("assets", {})[asset_id] = row
        self.document.setdefault("coverage", {}).setdefault(
            asset_id,
            {"tested": False, "last_intent_id": None, "finding_ids": [], "updated_at": utc_now()},
        )
        return row

    def mark_tested(self, asset_id: str, *, intent_id: str = "", finding_ids: Optional[Sequence[str]] = None) -> None:
        token = str(asset_id or "").strip()
        if not token:
            return
        cov = self.document.setdefault("coverage", {})
        row = dict(cov.get(token) or {})
        row["tested"] = True
        if intent_id:
            row["last_intent_id"] = intent_id
        if finding_ids:
            merged = list(row.get("finding_ids") or [])
            for item in finding_ids:
                fid = str(item or "").strip()
                if fid and fid not in merged:
                    merged.append(fid)
            row["finding_ids"] = merged
        row["updated_at"] = utc_now()
        cov[token] = row

    def untested_asset_ids(self, *, limit: int = 32) -> List[str]:
        assets = self.document.get("assets") or {}
        coverage = self.document.get("coverage") or {}
        pending: List[str] = []
        for asset_id in assets:
            cov = coverage.get(asset_id) if isinstance(coverage.get(asset_id), dict) else {}
            if not cov.get("tested"):
                pending.append(str(asset_id))
        pending.sort()
        return pending[: max(1, int(limit))]

    def seed_from_state(self, state: Any) -> List[str]:
        """Register root host and discovered endpoints from a live agent state."""
        created: List[str] = []
        raw = str(getattr(state, "raw_target", "") or "").strip()
        info = getattr(state, "target_info", None)
        info = info if isinstance(info, Mapping) else {}
        host = _normalize_host(str(info.get("url") or info.get("hostname") or raw))
        if host:
            root_id = stable_id(host, prefix="root")
            self.upsert_asset({
                "id": root_id,
                "kind": "root_domain",
                "label": host,
                "parent_id": None,
                "dedup_key": host,
            })
            created.append(root_id)
            scheme = str(info.get("scheme") or "https").strip() or "https"
            port = info.get("port")
            try:
                port_num = int(port)
            except (TypeError, ValueError):
                port_num = 443 if scheme == "https" else 80
            svc_id = stable_id(host, scheme, port_num, prefix="svc")
            self.upsert_asset({
                "id": svc_id,
                "kind": "service",
                "label": f"{scheme}:{port_num}",
                "parent_id": root_id,
                "dedup_key": f"{host}|{scheme}|{port_num}",
            })
            created.append(svc_id)
            base_url = str(info.get("url") or f"{scheme}://{host}")
        else:
            svc_id = ""
            base_url = raw or ""

        kb = getattr(state, "knowledge_base", None)
        if not isinstance(kb, dict):
            kb = {}
        endpoints = list(kb.get("discovered_endpoints") or []) + list(kb.get("login_paths") or [])
        for endpoint in endpoints:
            path = str(endpoint or "").strip()
            if not path:
                continue
            if path.startswith("http"):
                parsed = urlparse(path)
                path = parsed.path or "/"
                base = f"{parsed.scheme}://{parsed.netloc}"
            else:
                base = base_url
            key = _endpoint_dedup_key(base, path)
            ep_id = stable_id(key, prefix="ep")
            self.upsert_asset({
                "id": ep_id,
                "kind": "endpoint",
                "label": path[:240],
                "parent_id": svc_id or None,
                "dedup_key": key,
            })
            created.append(ep_id)
        return created