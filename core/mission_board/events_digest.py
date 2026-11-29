#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Fast tail reads on agent run journals (fleet status / stop reasons)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional


def _tail_bytes(path: Path, *, max_bytes: int = 48_000) -> bytes:
    if not path.is_file():
        return b""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
            return handle.read()
    except OSError:
        return b""


def _parse_jsonl_tail(blob: bytes, *, limit: int = 40) -> List[Dict[str, Any]]:
    text = blob.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    rows: List[Dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def tail_events(path: Path, *, limit: int = 40) -> List[Dict[str, Any]]:
    return _parse_jsonl_tail(_tail_bytes(path), limit=limit)


def latest_event_phase(run_dir: Path) -> str:
    rows = tail_events(run_dir / "events.jsonl", limit=30)
    for row in reversed(rows):
        phase = str(row.get("phase") or "").strip()
        if phase:
            return phase
    return ""


def last_campaign_outcome(run_dir: Path) -> Dict[str, Any]:
    """Infer agent-side stop reason when launcher manifest is stale or instantaneous."""
    events_path = run_dir / "events.jsonl"
    has_events = events_path.is_file()
    rows = tail_events(events_path, limit=60) if has_events else []
    stop_reason = ""
    stop_summary = ""
    phase = ""
    for row in reversed(rows):
        kind = str(row.get("kind") or row.get("event") or "").lower()
        if kind in {"stop", "cancel", "campaign_stop"}:
            stop_reason = str(row.get("reason") or row.get("stop_reason") or "").strip()
            stop_summary = str(row.get("summary") or row.get("message") or "").strip()
            phase = str(row.get("phase") or "").strip()
            break
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        nested = str(details.get("reason") or "").strip()
        if nested:
            stop_reason = nested
            stop_summary = str(row.get("summary") or row.get("message") or "").strip()
            phase = str(row.get("phase") or "").strip()
            break
    return {
        "has_events": has_events,
        "stop_reason": stop_reason,
        "stop_summary": stop_summary,
        "phase": phase,
    }


def manifest_instant_fail(manifest: Dict[str, Any], *, max_seconds: float = 2.0) -> bool:
    if str(manifest.get("status") or "").lower() != "failed":
        return False
    started = str(manifest.get("started_at") or "")
    finished = str(manifest.get("finished_at") or "")
    if not started or not finished:
        return False
    try:
        from datetime import datetime

        def _parse(token: str) -> datetime:
            token = token.replace("Z", "+00:00")
            return datetime.fromisoformat(token)

        delta = (_parse(finished) - _parse(started)).total_seconds()
    except (TypeError, ValueError):
        return False
    return delta <= max_seconds


def reconcile_status_with_events(
    status: str,
    run_dir: Path,
    manifest: Dict[str, Any],
    checkpoint: Dict[str, Any],
) -> tuple[str, str]:
    """Return (display_status, human_stop_or_error_line)."""
    state = checkpoint.get("state") if isinstance(checkpoint.get("state"), dict) else {}
    line = str(state.get("error") or manifest.get("error") or "").strip()
    outcome = last_campaign_outcome(run_dir)
    reason = outcome.get("stop_reason") or ""
    summary = outcome.get("stop_summary") or ""

    if reason:
        line = summary or reason.replace("_", " ")
    st = str(status or "unknown").lower()

    if manifest.get("error") and not outcome.get("has_events"):
        err = str(manifest.get("error") or "")[:300]
        return "failed", err or line

    if reason and st in {"running", "queued", "unknown"}:
        if reason == "operator_stop":
            return "stopped", line or "Stopped by operator"
        if reason in {"request_budget_exhausted", "token_budget_exhausted"}:
            return "paused", line or "Request budget exhausted — resume with a larger budget"
        return "paused", line or reason.replace("_", " ")

    if manifest_instant_fail(manifest) and outcome.get("has_events"):
        if reason in {"request_budget_exhausted", "token_budget_exhausted", "operator_stop"}:
            if reason == "operator_stop":
                return "stopped", line or "Stopped by operator"
            return "paused", line or reason.replace("_", " ")
        if checkpoint:
            return "paused", line or "Waiting for resume"
        return "paused", line or "Agent progress on disk (launcher blip ignored)"

    if st == "failed" and reason and not manifest.get("error"):
        if reason == "operator_stop":
            return "stopped", line
        if reason in {"request_budget_exhausted", "token_budget_exhausted"}:
            return "paused", line or reason.replace("_", " ")
        if outcome.get("has_events"):
            return "paused", line or reason.replace("_", " ")

    if not line and reason:
        line = summary or reason.replace("_", " ")
    return st, line