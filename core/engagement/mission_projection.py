#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Project agent runtime into workspace assets and per-run exploration JSON."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from core.engagement.asset_store import MissionAssetStore
from core.engagement.exploration_store import MissionExplorationGraph, MissionFrontier
from core.engagement.util import stable_id
from core.schemas.validation import SchemaValidationError


def _paths_and_run(state: Any) -> tuple[Any, str]:
    store = getattr(state, "run_store", None)
    paths = getattr(store, "paths", None) if store is not None else None
    run_id = str(getattr(state, "run_id", "") or getattr(store, "run_id", "") or "run")
    return paths, run_id


def _campaign_goal_label(state: Any) -> str:
    for attr in ("campaign_goal", "goal", "mission_goal"):
        value = str(getattr(state, attr, "") or "").strip()
        if value:
            return value
    kb = getattr(state, "knowledge_base", None)
    if isinstance(kb, dict):
        nested = str(kb.get("campaign_goal") or kb.get("goal") or "").strip()
        if nested:
            return nested
    return "recon"


def _default_asset_for_intent(assets: MissionAssetStore) -> str:
    rows = list((assets.document.get("assets") or {}).values())
    for row in rows:
        if isinstance(row, dict) and row.get("kind") == "endpoint":
            return str(row.get("id") or "")
    for row in rows:
        if isinstance(row, dict) and row.get("kind") == "root_domain":
            return str(row.get("id") or "")
    return ""


def project_mission_layers(state: Any, phase: str) -> None:
    """Sync assets, exploration goal, and frontier hints after a checkpoint."""
    paths, run_id = _paths_and_run(state)
    if paths is None:
        return
    try:
        assets = MissionAssetStore.open(paths)
        assets.seed_from_state(state)
        exploration = MissionExplorationGraph.open(paths, run_id)
        goal_id = exploration.ensure_goal(_campaign_goal_label(state))
        frontier = MissionFrontier.open(paths, run_id)

        if str(phase or "").lower() in {"scan", "analyze", "reason", "plan", "init"}:
            pending = assets.untested_asset_ids(limit=24)
            for asset_id in pending:
                intent_id = stable_id(run_id, "cover", asset_id, phase, prefix="int")
                frontier.enqueue(
                    intent_id,
                    [asset_id],
                    priority=40,
                    worker_hint=str(phase or "scan"),
                    label=f"cover:{asset_id}",
                )
                if not any(n.get("id") == intent_id for n in (exploration.document.get("nodes") or [])):
                    exploration.add_intent(
                        f"cover asset {asset_id}",
                        parent_goal_id=goal_id,
                        status="ready",
                        metadata={"phase": phase, "source": "frontier"},
                        asset_ids=[asset_id],
                        intent_id=intent_id,
                    )

        anchors_from_findings(state, exploration, assets, goal_id)
        assets.save()
        exploration.save()
        frontier.save()
    except (OSError, SchemaValidationError, ValueError, TypeError):
        return


def anchors_from_findings(
    state: Any,
    exploration: MissionExplorationGraph,
    assets: MissionAssetStore,
    goal_id: str,
) -> None:
    buckets = (
        getattr(state, "contextual_findings", None),
        getattr(state, "vulnerable_results", None),
    )
    default_asset = _default_asset_for_intent(assets)
    for bucket in buckets:
        if not isinstance(bucket, list):
            continue
        for row in bucket:
            if not isinstance(row, Mapping):
                continue
            title = str(row.get("title") or row.get("message") or row.get("path") or "finding")[:240]
            intent_id = exploration.add_intent(
                f"validate {title}",
                parent_goal_id=goal_id,
                status="completed",
                metadata={"module_path": str(row.get("path") or row.get("module") or "")},
                asset_ids=[default_asset] if default_asset else None,
            )
            if default_asset:
                assets.mark_tested(default_asset, intent_id=intent_id)


def record_specialist_intents(
    state: Any,
    records: Sequence[Any],
    *,
    phase: str = "",
    mode: str = "",
) -> None:
    paths, run_id = _paths_and_run(state)
    if paths is None or not records:
        return
    phase_name = str(phase or getattr(state, "current_phase", "") or "reason")
    try:
        assets = MissionAssetStore.open(paths)
        exploration = MissionExplorationGraph.open(paths, run_id)
        frontier = MissionFrontier.open(paths, run_id)
        goal_id = exploration.ensure_goal(_campaign_goal_label(state))
        default_asset = _default_asset_for_intent(assets)

        for row in records:
            specialist = str(getattr(row, "specialist", "") or "")
            task_id = str(getattr(row, "task_id", "") or "")
            label = f"{phase_name}:{specialist or 'specialist'}"
            intent_id = exploration.add_intent(
                label,
                parent_goal_id=goal_id,
                status="completed",
                metadata={
                    "mode": mode,
                    "specialist": specialist,
                    "task_id": task_id,
                    "duration_ms": getattr(row, "duration_ms", None),
                    "outcome_verdict": getattr(row, "outcome_verdict", ""),
                },
                asset_ids=[default_asset] if default_asset else None,
            )
            if default_asset:
                assets.mark_tested(default_asset, intent_id=intent_id)
            proposals = list(getattr(row, "proposals", None) or [])
            for proposal in proposals[:8]:
                action = getattr(proposal, "action", None)
                path = str(getattr(action, "path", "") or "")
                conf = getattr(proposal, "confidence", 0.0)
                fact_label = path or str(getattr(proposal, "id", "") or "proposal")
                exploration.add_fact(
                    fact_label,
                    intent_id=intent_id,
                    metadata={"confidence": conf, "module_path": path},
                )
            frontier.claim(intent_id, lease=specialist or task_id or "specialist")

        assets.save()
        exploration.save()
        frontier.save()
        _append_trace(paths, run_id, records, mode=mode, phase=phase_name)
    except (OSError, SchemaValidationError, ValueError, TypeError):
        return


def _append_trace(paths: Any, run_id: str, records: Sequence[Any], *, mode: str, phase: str) -> None:
    trace_path = Path(paths.run_dir(run_id)) / "traces.jsonl"
    trace_path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for row in records:
        payload = {
            "phase": phase,
            "mode": mode,
            "specialist": getattr(row, "specialist", ""),
            "task_id": getattr(row, "task_id", ""),
            "proposal_count": len(getattr(row, "proposals", None) or []),
            "duration_ms": getattr(row, "duration_ms", None),
        }
        lines.append(__import__("json").dumps(payload, ensure_ascii=False))
    if not lines:
        return
    with trace_path.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(line + "\n")


def open_mission_paths(state: Any) -> Optional[dict[str, Path]]:
    paths, run_id = _paths_and_run(state)
    if paths is None:
        return None
    return {
        "assets": Path(paths.memory_dir) / MissionAssetStore.FILENAME,
        "exploration": paths.run_dir(run_id) / MissionExplorationGraph.FILENAME,
        "frontier": paths.run_dir(run_id) / MissionFrontier.FILENAME,
        "traces": paths.run_dir(run_id) / "traces.jsonl",
    }