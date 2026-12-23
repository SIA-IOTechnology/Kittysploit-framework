#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""LLM rerank of a heuristic module shortlist for one campaign phase.

The catalog score still proposes candidates. When an operator LLM is connected,
it keeps only the checks that match the observed stack and the campaign goal,
instead of spraying unrelated CVE detectors.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from core.output_handler import print_status
from interfaces.command_system.builtin.agent.local_llm import LocalLLMService
from interfaces.command_system.builtin.agent.model_router import llm_runtime_available
from interfaces.command_system.builtin.agent.strategic_llm_policy import (
    llm_budget_exhausted,
    resolve_llm_model,
)


_INSTRUCTION = (
    "You are the lead operator of an authorized penetration test. "
    "Choose the next checks from CANDIDATES only. "
    "Prefer modules that match OBSERVED technology and CAMPAIGN_GOAL. "
    "Drop generic CVE scanners that do not fit OBSERVED technology or requires_tech on candidates. "
    "If a login, upload, or known product is already confirmed, prefer the shortest path "
    "to a verified finding or session over more fingerprinting. "
    "Reply with JSON keys selected_paths (array of candidate paths, best first) and rationale (string). "
    "Never invent paths."
)


def apply_llm_phase_choice(
    pool: Sequence[Mapping[str, Any]],
    plan: Mapping[str, Any],
    limit: int,
) -> List[Dict[str, Any]]:
    """Reorder a heuristic pool using an LLM plan. Unknown paths are ignored."""
    by_path = {}
    for row in pool:
        if isinstance(row, dict) and row.get("path"):
            by_path[str(row["path"])] = row
    chosen: List[Dict[str, Any]] = []
    for raw in plan.get("selected_paths") or []:
        path = str(raw or "").strip()
        row = by_path.get(path)
        if row is None or row in chosen:
            continue
        chosen.append(row)
        if len(chosen) >= max(1, int(limit)):
            break
    confidence = 0.5
    try:
        confidence = float(plan.get("reasoning_confidence") or 0.5)
    except (TypeError, ValueError):
        confidence = 0.5
    if chosen and confidence >= 0.55:
        return chosen
    for row in pool:
        if row not in chosen:
            chosen.append(row)
        if len(chosen) >= max(1, int(limit)):
            break
    return chosen[: max(1, int(limit))]


def _remote_opt_in(endpoint: str) -> bool:
    host = (urlsplit(str(endpoint or "")).hostname or "").lower()
    return bool(host) and host not in {"127.0.0.1", "::1", "localhost"}


def _candidate_for_llm(row: Mapping[str, Any]) -> Dict[str, Any]:
    path = str(row.get("path") or "")
    agent = row.get("agent") if isinstance(row.get("agent"), dict) else {}
    requires = agent.get("requires") if isinstance(agent.get("requires"), dict) else {}
    desc = str(row.get("description") or "").strip()
    tags = row.get("tags") if isinstance(row.get("tags"), (list, tuple)) else []
    return {
        "path": path,
        "name": str(row.get("name") or path.rsplit("/", 1)[-1]),
        "tags": [str(t) for t in tags[:5] if str(t).strip()],
        "risk": str(agent.get("risk") or ""),
        "requires_tech": [str(t) for t in (requires.get("tech_hints_any") or [])[:5]],
        "summary": desc[:140],
    }


def _observation(state: Any, pool: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    kb = state.knowledge_base if isinstance(getattr(state, "knowledge_base", None), dict) else {}
    hints = [str(item) for item in (kb.get("tech_hints") or [])][:12]
    signals = [str(item) for item in (kb.get("risk_signals") or [])][:10]
    services = [str(item) for item in (kb.get("identified_services") or [])][:8]
    executed = [str(item) for item in (getattr(state, "executed_actions", None) or [])][-8:]
    candidates = []
    for row in list(pool)[:16]:
        if not isinstance(row, dict):
            continue
        path = str(row.get("path") or "")
        if not path:
            continue
        candidates.append(_candidate_for_llm(row))
    return {
        "campaign_goal": str(getattr(state, "campaign_goal", "") or ""),
        "phase": str(getattr(state, "current_phase", "") or ""),
        "observed_tech": hints,
        "risk_signals": signals,
        "identified_services": services,
        "recent_actions": executed,
        "candidates": candidates,
    }


def rerank_phase_with_llm(
    state: Any,
    pool: Sequence[Mapping[str, Any]],
    limit: int,
) -> Optional[List[Dict[str, Any]]]:
    """Return a reordered shortlist, or None to keep the heuristic order."""
    if limit <= 0 or len(pool) < 2:
        return None
    if not llm_runtime_available(state) or llm_budget_exhausted(state):
        return None
    endpoint = str(getattr(state, "llm_endpoint", "") or "http://127.0.0.1:11434/api/chat")
    model = resolve_llm_model(state)
    llm = getattr(state, "local_llm", None) or LocalLLMService()
    plan = llm.query_json(
        endpoint=endpoint,
        model=model,
        instruction=_INSTRUCTION,
        payload=_observation(state, pool),
        timeout=25,
        allow_remote=_remote_opt_in(endpoint),
    )
    if not isinstance(plan, dict) or not plan.get("selected_paths"):
        return None
    metrics = getattr(state, "metrics", None)
    if metrics is not None and hasattr(metrics, "llm_calls"):
        metrics.llm_calls = int(getattr(metrics, "llm_calls", 0) or 0) + 1
    rationale = str(plan.get("rationale") or "").strip()
    if rationale:
        print_status(f"LLM phase plan: {rationale[:220]}")
    ordered = apply_llm_phase_choice(pool, plan, limit)
    return ordered or None