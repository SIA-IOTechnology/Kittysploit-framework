#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Operator stop signals for KittyMission (cooperative cancel via run dir flag)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from core.mission_board.catalog import MissionCatalog, _read_json
from interfaces.command_system.builtin.agent.run_store import (
    AgentPathService,
    AgentRunStore,
    _safe_component,
    atomic_write_json,
)

OPERATOR_STOP_FILE = "operator_stop.json"


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def operator_stop_path(run_dir: Path) -> Path:
    return run_dir / OPERATOR_STOP_FILE


def is_operator_stop_requested(run_dir: Path) -> bool:
    payload = _read_json(operator_stop_path(run_dir))
    return bool(payload.get("requested"))


def run_dir_for_agent_state(state: Any) -> Optional[Path]:
    run_id = str(getattr(state, "run_id", "") or "").strip()
    if not run_id:
        return None
    store = getattr(state, "run_store", None)
    if store is not None:
        paths = getattr(store, "paths", None)
        if paths is not None:
            return paths.run_dir(run_id)
    workspace = _safe_component(str(getattr(state, "workspace", "default") or "default"), "default")
    root = Path(os.environ.get("KITTYSPLOIT_AGENT_HOME", "~/.kittysploit/agent")).expanduser()
    return root / workspace / "runs" / _safe_component(run_id, "run")


def request_operator_stop(
    framework: Any,
    workspace: str,
    run_id: str,
    *,
    reason: str = "operator_stop",
) -> Dict[str, Any]:
    catalog = MissionCatalog(framework)
    paths = catalog.workspace_paths(workspace)
    run_dir = paths.run_dir(run_id)
    if not run_dir.is_dir():
        return {"ok": False, "error": "run_not_found"}

    atomic_write_json(
        operator_stop_path(run_dir),
        {"requested": True, "reason": str(reason or "operator_stop")[:120], "at": _now_iso()},
    )

    manifest = _read_json(run_dir / "mission_manifest.json")
    manifest["status"] = "stopped"
    manifest["stop_reason"] = str(reason or "operator_stop")[:120]
    manifest["stopped_at"] = _now_iso()
    atomic_write_json(run_dir / "mission_manifest.json", manifest)

    from interfaces.command_system.builtin.agent.agent_flow_control import (
        _load_state_from_run_checkpoint,
        request_flow_stop,
    )
    from interfaces.command_system.builtin.agent.runtime_policy import CancellationToken
    from interfaces.command_system.builtin.agent.state import agent_state_checkpoint_dict

    state = _load_state_from_run_checkpoint(run_id, framework)
    checkpoint_saved = False
    if state is not None:
        request_flow_stop(state, reason=reason)
        token = getattr(state, "cancellation_token", None)
        if token is None or not hasattr(token, "cancel"):
            token = CancellationToken()
            state.cancellation_token = token
        if hasattr(token, "cancel"):
            token.cancel(str(reason or "operator_stop"))
        store = AgentRunStore(paths, run_id)
        phase = str(getattr(state, "current_phase", "") or "mission_board")
        store.save_checkpoint(phase, agent_state_checkpoint_dict(state))
        checkpoint_saved = True

    return {
        "ok": True,
        "run_id": run_id,
        "workspace": paths.workspace,
        "checkpoint_saved": checkpoint_saved,
        "reason": reason,
    }