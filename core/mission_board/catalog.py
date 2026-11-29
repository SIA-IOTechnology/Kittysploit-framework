#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from interfaces.command_system.builtin.agent.run_store import AgentPathService


def _mtime_iso(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        ts = path.stat().st_mtime
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except OSError:
        return ""


def _read_json(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


class MissionCatalog:
    """Enumerate agent workspaces and runs from on-disk JSON."""

    def __init__(self, framework: Any = None, *, agent_home: Optional[str] = None) -> None:
        self.framework = framework
        self.agent_home = Path(
            agent_home or os.environ.get("KITTYSPLOIT_AGENT_HOME", "~/.kittysploit/agent")
        ).expanduser()

    def list_workspaces(self) -> List[str]:
        if not self.agent_home.is_dir():
            return ["default"]
        names = [
            child.name
            for child in self.agent_home.iterdir()
            if child.is_dir() and ((child / "runs").is_dir() or (child / "memory").is_dir())
        ]
        return sorted(names) or ["default"]

    def workspace_paths(self, workspace: str) -> AgentPathService:
        from interfaces.command_system.builtin.agent.run_store import _safe_component

        svc = AgentPathService(base_dir=str(self.agent_home))
        svc.workspace = _safe_component(workspace, "default")
        svc.root = self.agent_home / svc.workspace
        svc.ensure()
        return svc

    def list_runs(
        self,
        workspace: str = "default",
        *,
        limit: int = 200,
        light: bool = False,
        active_threads: Optional[Set[str]] = None,
    ) -> List[Dict[str, Any]]:
        from core.mission_board.events_digest import reconcile_status_with_events

        paths = self.workspace_paths(workspace)
        runs_dir = paths.runs_dir
        if not runs_dir.is_dir():
            return []
        rows: List[Dict[str, Any]] = []
        for entry in sorted(runs_dir.iterdir(), key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True):
            if not entry.is_dir():
                continue
            run_id = entry.name
            checkpoint = _read_json(entry / "checkpoint.json")
            frontier = _read_json(entry / "frontier.json")
            manifest = _read_json(entry / "mission_manifest.json")
            exploration: Dict[str, Any] = {}
            if not light:
                exploration = _read_json(entry / "exploration.json")
            state = checkpoint.get("state") if isinstance(checkpoint.get("state"), dict) else {}
            target = str(state.get("raw_target") or manifest.get("target") or "")
            phase = str(checkpoint.get("phase") or state.get("current_phase") or manifest.get("phase") or "unknown")
            if light and phase in {"", "unknown"}:
                from core.mission_board.events_digest import latest_event_phase

                ev_phase = latest_event_phase(entry)
                if ev_phase:
                    phase = ev_phase
            status = self._infer_status(entry, checkpoint, manifest)
            status, status_line = reconcile_status_with_events(status, entry, manifest, checkpoint)
            metrics = state.get("metrics") if isinstance(state.get("metrics"), dict) else {}
            if light:
                nodes = []
                intent_count = int(metrics.get("intent_count") or 0)
                finding_count = int(metrics.get("finding_count") or 0)
            else:
                nodes = exploration.get("nodes") or []
                intent_count = len([n for n in nodes if isinstance(n, dict) and n.get("kind") == "intent"])
                finding_count = len([n for n in nodes if isinstance(n, dict) and n.get("kind") == "finding"])
            if active_threads is not None:
                status = self.reconcile_display_status(
                    status,
                    entry,
                    checkpoint,
                    manifest,
                    active_thread=run_id in active_threads,
                )
            rows.append({
                "run_id": run_id,
                "workspace": workspace,
                "target": target,
                "phase": phase,
                "status": status,
                "campaign_goal": str(state.get("campaign_goal") or manifest.get("goal") or ""),
                "safety_profile": str(state.get("safety_profile") or manifest.get("safety_profile") or ""),
                "updated_at": _mtime_iso(entry / "checkpoint.json")
                or _mtime_iso(entry / "mission_manifest.json")
                or _mtime_iso(entry / "events.jsonl"),
                "intent_count": intent_count,
                "finding_count": finding_count,
                "ready_intents": len(frontier.get("ready") or []),
                "claimed_intents": len(frontier.get("claimed") or {}),
                "error": status_line or str(state.get("error") or manifest.get("error") or ""),
                "active_thread": run_id in active_threads if active_threads is not None else False,
            })
            if len(rows) >= max(1, int(limit)):
                break
        return rows

    @staticmethod
    def _infer_status(run_dir: Path, checkpoint: Dict[str, Any], manifest: Dict[str, Any]) -> str:
        stop_flag = _read_json(run_dir / "operator_stop.json")
        if stop_flag.get("requested"):
            return "stopped"
        explicit = str(manifest.get("status") or "").strip().lower()
        if explicit in {"running", "queued", "completed", "failed", "stopped", "paused"}:
            return explicit
        state = checkpoint.get("state") if isinstance(checkpoint.get("state"), dict) else {}
        if state.get("error"):
            return "failed"
        if state.get("campaign_stop_reason"):
            return "completed"
        if checkpoint.get("phase") == "report" and not state.get("error"):
            return "completed"
        if checkpoint:
            return "paused"
        if manifest:
            return "running"
        if (run_dir / "events.jsonl").is_file():
            return "paused"
        return "unknown"

    @staticmethod
    def reconcile_display_status(
        status: str,
        run_dir: Path,
        checkpoint: Dict[str, Any],
        manifest: Dict[str, Any],
        *,
        active_thread: bool = False,
    ) -> str:
        """Avoid stale RUNNING when the KittyMission worker thread is gone."""
        st = str(status or "unknown").strip().lower()
        has_checkpoint = bool(checkpoint)
        has_events = (run_dir / "events.jsonl").is_file()
        if st in {"running", "queued"} and not active_thread:
            if manifest.get("error"):
                return "failed"
            if manifest.get("status") == "failed":
                return "failed"
            if has_checkpoint or has_events:
                return "paused"
            return "stalled"
        return st

    def fleet_summary(self) -> Dict[str, Any]:
        workspaces = self.list_workspaces()
        runs: List[Dict[str, Any]] = []
        for ws in workspaces:
            runs.extend(self.list_runs(ws, limit=500, light=True))
        by_status: Dict[str, int] = {}
        for row in runs:
            key = str(row.get("status") or "unknown")
            by_status[key] = by_status.get(key, 0) + 1
        return {
            "workspace_count": len(workspaces),
            "run_count": len(runs),
            "by_status": by_status,
            "workspaces": workspaces,
        }