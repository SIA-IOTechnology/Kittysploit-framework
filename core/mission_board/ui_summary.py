#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Human-oriented summaries for KittyMission UI (no raw JSON required)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping


def _clip(text: str, limit: int = 120) -> str:
    token = str(text or "").strip()
    if len(token) <= limit:
        return token
    return token[: limit - 1] + "…"


def build_run_ui_summary(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    flow = snapshot.get("flow") if isinstance(snapshot.get("flow"), dict) else {}
    frontier = snapshot.get("frontier") if isinstance(snapshot.get("frontier"), dict) else {}
    exploration = snapshot.get("exploration") if isinstance(snapshot.get("exploration"), dict) else {}
    explain = snapshot.get("explain") if isinstance(snapshot.get("explain"), dict) else {}
    budget = frontier.get("budget") if isinstance(frontier.get("budget"), dict) else {}

    ready: List[Dict[str, Any]] = []
    for row in frontier.get("ready") or []:
        if not isinstance(row, dict):
            continue
        ready.append({
            "intent_id": row.get("intent_id"),
            "label": row.get("label") or row.get("worker_hint") or row.get("intent_id"),
            "priority": row.get("priority"),
            "asset_ids": row.get("asset_ids") or [],
        })

    nodes = exploration.get("nodes") or []
    intents = [n for n in nodes if isinstance(n, dict) and n.get("kind") == "intent"]
    findings_nodes = [n for n in nodes if isinstance(n, dict) and n.get("kind") == "finding"]

    decisions = explain.get("decisions") or []
    recent_decisions = []
    for row in decisions[-8:]:
        if not isinstance(row, dict):
            continue
        recent_decisions.append({
            "phase": row.get("phase"),
            "module": row.get("module"),
            "reason": _clip(str(row.get("reason") or row.get("chosen") or ""), 160),
        })

    barrier = flow.get("barrier") if isinstance(flow.get("barrier"), dict) else None
    subtasks_planned = int(flow.get("subtasks_planned") or 0)
    subtasks_done = int(flow.get("subtasks_done") or 0)
    validation_pending = int(flow.get("validation_pending") or 0)
    campaign_goal = str(snapshot.get("campaign_goal") or flow.get("campaign_goal") or "")
    barrier_prompt = ""
    if barrier:
        barrier_prompt = _clip(
            str(
                barrier.get("question")
                or barrier.get("prompt")
                or barrier.get("message")
                or barrier.get("type")
                or ""
            ),
            300,
        )

    activity: List[Dict[str, str]] = []
    for ev in snapshot.get("events_tail") or []:
        if not isinstance(ev, dict):
            continue
        activity.append(_friendly_event(ev))

    token_cap = budget.get("token_cap")
    tokens_spent = int(budget.get("tokens_spent") or 0)
    budget_hint = ""
    if token_cap:
        remain = max(0, int(token_cap) - tokens_spent)
        budget_hint = f"{remain} tokens remaining (cap {token_cap})"

    session_rows = snapshot.get("sessions") if isinstance(snapshot.get("sessions"), list) else []
    tailnet = snapshot.get("tailnet") if isinstance(snapshot.get("tailnet"), dict) else {}
    return {
        "awaiting_operator": bool(flow.get("awaiting_operator")),
        "barrier_prompt": barrier_prompt,
        "validation_pending": validation_pending,
        "subtasks_planned": subtasks_planned,
        "subtasks_done": subtasks_done,
        "frontier_ready": ready[:12],
        "frontier_ready_count": len(ready),
        "intent_count": len(intents),
        "finding_nodes": len(findings_nodes),
        "recent_decisions": recent_decisions,
        "activity_feed": activity[-20:],
        "budget_hint": budget_hint,
        "campaign_goal": campaign_goal,
        "goal_progress_label": _goal_label(snapshot),
        "session_count": len(session_rows),
        "has_shell": len(session_rows) > 0 or bool((snapshot.get("mission_session_ids") or [])),
        "tailnet_online_peers": int(tailnet.get("online_count") or 0),
        "tailnet_mission": (tailnet.get("mission") or {}).get("name") if tailnet else "",
        "tailnet_suggested_lhost": str(tailnet.get("suggested_lhost") or ""),
    }


_KIND_LABEL = {
    "module_decision": "Check",
    "phase": "Step",
    "stop": "Stopped",
    "module_result": "Result",
    "finding": "Finding",
}


def _friendly_event(ev: Mapping[str, Any]) -> Dict[str, str]:
    kind = str(ev.get("kind") or ev.get("event") or "event")
    phase = str(ev.get("phase") or "")
    modules = ev.get("modules") if isinstance(ev.get("modules"), list) else []
    module = str(ev.get("path") or (modules[0] if modules else "") or "")
    raw = str(ev.get("summary") or ev.get("message") or "").strip()
    stack_match = re.search(r"stack `([^`]+)`", raw, re.I)
    stack = stack_match.group(1) if stack_match else ""
    short = module.rsplit("/", 1)[-1].replace("_", " ") if module else ""
    if "Best next validation" in raw or "stack evidence" in raw:
        detail = f"Looking for {stack}" if stack else "Running a check"
    elif raw.lower().startswith("selected "):
        detail = raw.split("|", 1)[0].strip()
    elif raw.lower().startswith("campaign stopped"):
        detail = raw.replace("Campaign stopped", "Stopped").split(":", 1)[-1].strip().replace("_", " ")
    else:
        detail = raw.split("|", 1)[0].strip()
    title = short or _KIND_LABEL.get(kind, kind.replace("_", " "))
    if kind == "phase" and not short:
        title = phase.replace("-", " ") or "Phase"
        detail = detail or raw
    return {
        "kind": kind,
        "badge": _KIND_LABEL.get(kind, kind.replace("_", " ")),
        "title": _clip(title, 80),
        "summary": _clip(detail, 160),
        "phase": phase.replace("-", " "),
        "module": module,
        "stack": stack,
    }


def _goal_label(snapshot: Mapping[str, Any]) -> str:
    goal = str(snapshot.get("campaign_goal") or "").strip().lower()
    phase = str(snapshot.get("current_phase") or "").strip().lower()
    status = str(snapshot.get("status") or "").strip().lower()
    if status == "stalled":
        return "Stalled (no live agent)"
    if status == "stopped":
        return "Stopped by operator"
    if status == "failed":
        detail = str(snapshot.get("status_detail") or "").strip()
        if detail:
            return detail[:160]
        return "Mission failed — see error banner"
    if status == "paused":
        detail = str(snapshot.get("status_detail") or "").strip()
        if detail:
            return detail[:160]
        return "Waiting for resume"
    if status == "completed":
        return "Goal closed (report phase)"
    if phase in {"act", "exploit"} and "shell" in goal.replace("-", "_"):
        return "Pursuing shell / session"
    if phase in {"scan", "analyze", "recon", "cms-probe", "crawl", "reachability", "fingerprint"}:
        return f"Live recon · {phase}"
    if phase == "reason":
        return "Prioritization & validation"
    if phase in {"exploit", "act"}:
        return "KittySploit exploitation"
    if phase == "report":
        return "Reporting"
    if phase:
        return phase.capitalize()
    return "In progress"