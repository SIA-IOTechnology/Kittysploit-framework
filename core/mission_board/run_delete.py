#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Remove an agent run directory from disk (fleet housekeeping)."""

from __future__ import annotations

import shutil
from typing import Any, Dict

from core.mission_board.catalog import MissionCatalog


def delete_agent_run(
    framework: Any,
    workspace: str,
    run_id: str,
    *,
    active_run_ids: Any = None,
) -> Dict[str, Any]:
    catalog = MissionCatalog(framework)
    paths = catalog.workspace_paths(workspace)
    run_dir = paths.run_dir(run_id)
    token = str(run_id or "").strip()
    if not token:
        return {"ok": False, "error": "run_id_required"}
    if active_run_ids is not None:
        active = {str(r) for r in active_run_ids}
        if token in active:
            return {
                "ok": False,
                "error": "run_active",
                "message": "Stop the mission before deleting this task.",
            }
    if not run_dir.is_dir():
        return {"ok": False, "error": "run_not_found"}
    try:
        shutil.rmtree(run_dir)
    except OSError as exc:
        return {"ok": False, "error": "delete_failed", "message": str(exc)[:300]}
    return {"ok": True, "run_id": token, "workspace": paths.workspace}