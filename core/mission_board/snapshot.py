#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.engagement.asset_store import MissionAssetStore
from core.engagement.graph import EngagementGraph
from core.mission_board.catalog import MissionCatalog, _mtime_iso, _read_json
from interfaces.command_system.builtin.agent.explain_service import AgentExplainService
from interfaces.command_system.builtin.agent.run_store import AgentRunStore


def build_workspace_overview(paths: Any) -> Dict[str, Any]:
    graph = EngagementGraph.open(paths)
    assets = MissionAssetStore.open(paths)
    asset_rows = list((assets.document.get("assets") or {}).values())
    coverage = assets.document.get("coverage") or {}
    tested = sum(1 for row in coverage.values() if isinstance(row, dict) and row.get("tested"))
    return {
        "workspace": getattr(paths, "workspace", "default"),
        "engagement": {
            "targets": len(graph.document.get("targets") or {}),
            "findings": len(graph.document.get("findings") or {}),
            "evidence": len(graph.document.get("evidence") or {}),
            "sessions": len(graph.document.get("sessions") or {}),
            "jobs": len(graph.document.get("jobs") or {}),
        },
        "assets": {
            "total": len(asset_rows),
            "tested": tested,
            "untested": max(0, len(asset_rows) - tested),
        },
        "last_proven_fact_id": (graph.document.get("cursor") or {}).get("last_proven_fact_id"),
    }


def _tail_text(path: Path, limit: int = 120) -> str:
    if limit <= 0 or not path.is_file():
        return ""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(max(0, size - 48_000))
            blob = handle.read()
    except OSError:
        return ""
    lines = blob.decode("utf-8", errors="replace").splitlines()
    return "\n".join(lines[-limit:])


def _tail_jsonl(path: Path, limit: int = 80) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    rows: List[Dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def build_mission_snapshot(
    framework: Any,
    workspace: str,
    run_id: str,
    *,
    verbose: bool = True,
    light: bool = False,
    active_thread: bool = False,
) -> Dict[str, Any]:
    catalog = MissionCatalog(framework)
    paths = catalog.workspace_paths(workspace)
    run_dir = paths.run_dir(run_id)
    store = AgentRunStore(paths, run_id)
    explain = AgentExplainService(framework, paths)

    checkpoint = {}
    try:
        checkpoint = store.load_checkpoint()
    except (OSError, ValueError):
        checkpoint = _read_json(run_dir / "checkpoint.json")

    exploration = _read_json(run_dir / "exploration.json")
    frontier = _read_json(run_dir / "frontier.json")
    manifest = _read_json(run_dir / "mission_manifest.json")
    assets_doc = _read_json(paths.memory_dir / "assets.json")
    engagement: Any
    if light:
        engagement = _read_json(paths.memory_dir / "engagement_graph.json")
    else:
        engagement = EngagementGraph.open(paths)

    state = checkpoint.get("state") if isinstance(checkpoint.get("state"), dict) else {}
    findings = []
    if not light:
        findings = [
            row for row in engagement.records("findings")
            if str((row.get("metadata") or {}).get("run_id") or "") in {"", run_id}
        ][:80]

    flow = {}
    if not light:
        try:
            from interfaces.command_system.builtin.agent.agent_flow_control import flow_status_for_run_id

            flow = flow_status_for_run_id(run_id, framework, verbose=verbose)
        except Exception:
            flow = {}

    evidence_rows = engagement.records("evidence")[:60] if not light else []
    from core.mission_board.session_bridge import attach_run_sessions

    tailnet_summary = {}
    try:
        from lib.network.tailnet_service import collect_inventory

        tailnet_summary = collect_inventory(demo=False)
        if not tailnet_summary.get("ok"):
            tailnet_summary = collect_inventory(demo=True)
    except Exception:
        tailnet_summary = {}

    payload = {
        "run_id": run_id,
        "workspace": workspace,
        "manifest": manifest,
        "evidence": evidence_rows,
        "checkpoint_phase": checkpoint.get("phase"),
        "target": state.get("raw_target") or manifest.get("target"),
        "campaign_goal": state.get("campaign_goal") or manifest.get("goal"),
        "current_phase": state.get("current_phase") or checkpoint.get("phase") or _phase_from_events(run_dir),
        "safety_profile": state.get("safety_profile") or manifest.get("safety_profile"),
        "status": _snapshot_status(catalog, run_dir, checkpoint, manifest, active_thread=active_thread),
        "updated_at": _mtime_iso(run_dir / "checkpoint.json") or _mtime_iso(run_dir / "mission_manifest.json"),
        "exploration": exploration,
        "frontier": frontier,
        "assets": assets_doc,
        "workspace_overview": build_workspace_overview(paths) if not light else {},
        "findings": findings[:40],
        "flow": flow,
        "explain": explain.explain(run_id) if not light else {},
        "events_tail": _tail_jsonl(store.events_path, 60 if not light else 24),
        "console_tail": _tail_text(run_dir / "console.log", 160 if not light else 80),
        "actions_tail": _tail_jsonl(store.actions_path, 40 if not light else 0),
        "traces_tail": _tail_jsonl(run_dir / "traces.jsonl", 40 if not light else 0),
        "specialists_tail": _tail_jsonl(store.specialists_path, 20 if not light else 0),
        "reports_dir": str(paths.reports_dir),
        "tailnet": {
            "online_count": tailnet_summary.get("online_count"),
            "peer_count": tailnet_summary.get("peer_count"),
            "suggested_lhost": tailnet_summary.get("suggested_lhost"),
            "mission": tailnet_summary.get("mission"),
            "demo": tailnet_summary.get("demo"),
        },
    }
    if not light:
        attach_run_sessions(framework, payload, state)
    outcome = _status_detail(run_dir, manifest, checkpoint)
    payload["status_detail"] = outcome.get("line", "")
    payload["stop_reason"] = outcome.get("stop_reason", "")
    from core.mission_board.ui_summary import build_run_ui_summary

    payload["ui_summary"] = build_run_ui_summary(payload)
    from core.mission_board.roe import exploration_surface_stats, governance_snapshot

    payload["governance"] = governance_snapshot(
        engagement,
        run_id,
        safety_profile=str(payload.get("safety_profile") or ""),
        profile=str(manifest.get("profile") or ""),
    )
    payload["surface_stats"] = exploration_surface_stats(exploration)
    from core.mission_board.run_highlights import highlights_from_state

    payload["highlights"] = highlights_from_state(state)
    return payload


def _phase_from_events(run_dir: Path) -> str:
    from core.mission_board.events_digest import tail_events

    rows = tail_events(run_dir / "events.jsonl", limit=40)
    for row in reversed(rows):
        phase = str(row.get("phase") or "").strip()
        kind = str(row.get("kind") or "").lower()
        if phase and kind in {"phase", "module_decision", "stop"}:
            return phase
    return ""


def _status_detail(run_dir: Path, manifest: Dict[str, Any], checkpoint: Dict[str, Any]) -> Dict[str, str]:
    from core.mission_board.events_digest import last_campaign_outcome, reconcile_status_with_events

    _, line = reconcile_status_with_events("", run_dir, manifest, checkpoint)
    outcome = last_campaign_outcome(run_dir)
    return {"line": line, "stop_reason": str(outcome.get("stop_reason") or "")}


def _snapshot_status(
    catalog: MissionCatalog,
    run_dir: Path,
    checkpoint: Dict[str, Any],
    manifest: Dict[str, Any],
    *,
    active_thread: bool,
) -> str:
    from core.mission_board.events_digest import reconcile_status_with_events

    base = catalog._infer_status(run_dir, checkpoint, manifest)
    base, _ = reconcile_status_with_events(base, run_dir, manifest, checkpoint)
    return catalog.reconcile_display_status(base, run_dir, checkpoint, manifest, active_thread=active_thread)