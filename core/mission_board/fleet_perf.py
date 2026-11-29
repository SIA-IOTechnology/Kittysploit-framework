#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""ETag / revision helpers so KittyMission can push deltas instead of hammering JSON."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Set


_WATCH_FILES = (
    "mission_manifest.json",
    "checkpoint.json",
    "frontier.json",
    "events.jsonl",
    "console.log",
    "operator_stop.json",
)


def run_dir_revision(run_dir: Path) -> str:
    parts: List[str] = [run_dir.name]
    for name in _WATCH_FILES:
        path = run_dir / name
        if path.is_file():
            try:
                stat = path.stat()
                parts.append(f"{name}:{stat.st_mtime_ns}:{stat.st_size}")
            except OSError:
                parts.append(f"{name}:missing")
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return digest[:16]


def fleet_revision(
    run_dirs: Sequence[Path],
    *,
    active_run_ids: Iterable[str] = (),
    workspace: str = "",
) -> str:
    tokens = [f"ws:{workspace}"]
    for run_dir in sorted(run_dirs, key=lambda p: p.name):
        tokens.append(run_dir_revision(run_dir))
    active = ",".join(sorted({str(r) for r in active_run_ids}))
    tokens.append(f"active:{active}")
    digest = hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()
    return f'W/"{digest}"'


def snapshot_revision(run_dir: Path, *, active_thread: bool) -> str:
    extra = "1" if active_thread else "0"
    digest = hashlib.sha256((run_dir_revision(run_dir) + extra).encode("utf-8")).hexdigest()
    return f'W/"{digest}"'


def decorate_fleet_rows(rows: List[Dict[str, Any]], active: Set[str]) -> None:
    for row in rows:
        rid = str(row.get("run_id") or "")
        row["active_thread"] = rid in active