#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Per-run exploration graph and intent frontier (JSON)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Sequence

from core.engagement.util import save_json, stable_id, utc_now
from core.schemas import SCHEMA_VERSION
from core.schemas.validation import jsonschema_available, validate_instance


class MissionExplorationGraph:
    """``runs/<run_id>/exploration.json`` — lineage for one agent run."""

    FILENAME = "exploration.json"

    def __init__(self, path: Path, *, run_id: str) -> None:
        self.path = Path(path)
        self.run_id = str(run_id or "run")
        self.document: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "goal_id": None,
            "nodes": [],
            "edges": [],
            "anchors": [],
            "graph_revision": 0,
        }
        self.load()

    @classmethod
    def open(cls, paths: Any, run_id: str) -> "MissionExplorationGraph":
        run_dir = paths.run_dir(run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        return cls(run_dir / cls.FILENAME, run_id=run_id)

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(payload, dict):
            return
        for key in ("schema_version", "run_id", "goal_id", "nodes", "edges", "anchors", "graph_revision"):
            if key in payload:
                self.document[key] = payload[key]

    def save(self) -> None:
        self.document["graph_revision"] = int(self.document.get("graph_revision") or 0) + 1
        if jsonschema_available():
            validate_instance("mission_exploration", self.document)
        save_json(self.path, self.document)

    def _node_index(self) -> Dict[str, int]:
        return {str(row.get("id")): idx for idx, row in enumerate(self.document.get("nodes") or []) if isinstance(row, dict)}

    def ensure_goal(self, label: str) -> str:
        text = str(label or "mission").strip() or "mission"
        goal_id = stable_id(self.run_id, text, prefix="goal")
        nodes: List[Dict[str, Any]] = list(self.document.get("nodes") or [])
        if not any(row.get("id") == goal_id for row in nodes):
            nodes.append({
                "id": goal_id,
                "kind": "goal",
                "label": text[:500],
                "status": "open",
                "metadata": {"created_at": utc_now()},
            })
            self.document["nodes"] = nodes
            self.document["goal_id"] = goal_id
        return goal_id

    def add_intent(
        self,
        label: str,
        *,
        parent_goal_id: str,
        status: str = "completed",
        metadata: Optional[Mapping[str, Any]] = None,
        asset_ids: Optional[Sequence[str]] = None,
        intent_id: str = "",
    ) -> str:
        goal_id = parent_goal_id or str(self.document.get("goal_id") or "")
        token = str(intent_id or "").strip()
        intent_id = token or stable_id(self.run_id, label, goal_id, prefix="int")
        meta = dict(metadata or {})
        meta.setdefault("created_at", utc_now())
        node = {
            "id": intent_id,
            "kind": "intent",
            "label": str(label or "intent")[:500],
            "status": status,
            "metadata": meta,
        }
        nodes: List[Dict[str, Any]] = list(self.document.get("nodes") or [])
        if not any(row.get("id") == intent_id for row in nodes):
            nodes.append(node)
            self.document["nodes"] = nodes
        edges: List[Dict[str, Any]] = list(self.document.get("edges") or [])
        if goal_id and not any(e.get("from") == goal_id and e.get("to") == intent_id for e in edges):
            edges.append({"from": goal_id, "to": intent_id, "relation": "spawns"})
            self.document["edges"] = edges
        for asset_id in asset_ids or []:
            token = str(asset_id or "").strip()
            if token:
                self._anchor(intent_id, token)
        return intent_id

    def add_fact(self, label: str, *, intent_id: str, metadata: Optional[Mapping[str, Any]] = None) -> str:
        fact_id = stable_id(intent_id, label, prefix="fact")
        nodes: List[Dict[str, Any]] = list(self.document.get("nodes") or [])
        if not any(row.get("id") == fact_id for row in nodes):
            nodes.append({
                "id": fact_id,
                "kind": "fact",
                "label": str(label or "fact")[:500],
                "status": "completed",
                "metadata": dict(metadata or {}),
            })
            self.document["nodes"] = nodes
        edges: List[Dict[str, Any]] = list(self.document.get("edges") or [])
        if intent_id:
            edges.append({"from": intent_id, "to": fact_id, "relation": "yields"})
            self.document["edges"] = edges
        return fact_id

    def _anchor(self, node_id: str, asset_id: str) -> None:
        anchors: List[Dict[str, Any]] = list(self.document.get("anchors") or [])
        if any(a.get("node_id") == node_id and a.get("asset_id") == asset_id for a in anchors):
            return
        anchors.append({"node_id": node_id, "asset_id": asset_id})
        self.document["anchors"] = anchors


class MissionFrontier:
    """``runs/<run_id>/frontier.json`` — ready queue and claims."""

    FILENAME = "frontier.json"

    def __init__(self, path: Path, *, run_id: str) -> None:
        self.path = Path(path)
        self.run_id = str(run_id or "run")
        self.document: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "ready": [],
            "claimed": {},
            "budget": {
                "tokens_spent": 0,
                "turns_spent": 0,
                "token_cap": _env_int("KITTYSPLOIT_AGENT_TASK_BUDGET_TOKENS"),
                "turn_cap": _env_int("KITTYSPLOIT_AGENT_TASK_BUDGET_TURNS"),
            },
            "graph_revision": 0,
        }
        self.load()

    @classmethod
    def open(cls, paths: Any, run_id: str) -> "MissionFrontier":
        run_dir = paths.run_dir(run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        return cls(run_dir / cls.FILENAME, run_id=run_id)

    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(payload, dict):
            return
        for key in ("schema_version", "run_id", "ready", "claimed", "budget", "graph_revision"):
            if key in payload:
                self.document[key] = payload[key]

    def save(self) -> None:
        self.document["graph_revision"] = int(self.document.get("graph_revision") or 0) + 1
        if jsonschema_available():
            validate_instance("mission_frontier", self.document)
        save_json(self.path, self.document)

    def enqueue(self, intent_id: str, asset_ids: Sequence[str], *, priority: int = 50, worker_hint: str = "", label: str = "") -> None:
        ready: List[Dict[str, Any]] = list(self.document.get("ready") or [])
        if any(row.get("intent_id") == intent_id for row in ready):
            return
        ready.append({
            "intent_id": intent_id,
            "priority": max(0, min(100, int(priority))),
            "asset_ids": [str(a) for a in asset_ids if str(a).strip()],
            "worker_hint": worker_hint or None,
            "label": label[:500] if label else None,
        })
        ready.sort(key=lambda row: -int(row.get("priority") or 0))
        self.document["ready"] = ready

    def claim(self, intent_id: str, lease: str) -> bool:
        token = str(intent_id or "").strip()
        if not token:
            return False
        claimed = dict(self.document.get("claimed") or {})
        if token in claimed:
            return False
        ready = [row for row in (self.document.get("ready") or []) if row.get("intent_id") != token]
        self.document["ready"] = ready
        claimed[token] = {"claimed_at": utc_now(), "lease": str(lease or "worker")}
        self.document["claimed"] = claimed
        return True

    def release_claim(self, intent_id: str) -> None:
        claimed = dict(self.document.get("claimed") or {})
        claimed.pop(str(intent_id or ""), None)
        self.document["claimed"] = claimed


def _env_int(name: str) -> Optional[int]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return max(0, int(raw))
    except ValueError:
        return None