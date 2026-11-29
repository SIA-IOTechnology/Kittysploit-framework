#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Rules-of-engagement copy for KittyMission (RedAmon-style operator gates)."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

SAFETY_ROE: Dict[str, str] = {
    "safe": "Read/active modules only. Intrusive and destructive actions are blocked.",
    "discreet": "Low-noise recon. Intrusive/destructive modules require explicit operator approval.",
    "normal": "Standard mission pace. Module-level risk gates and approvals still apply.",
    "aggressive": "Broader active testing when in scope. Destructive actions remain gated.",
}

RISK_LABELS: Dict[str, str] = {
    "read": "Passive read / discovery",
    "active": "Active validation (non-intrusive)",
    "intrusive": "Intrusive exploit & session attempts",
    "destructive": "Destructive / persistence (always gated)",
}


def safety_roe_summary(profile: str) -> str:
    key = str(profile or "normal").strip().lower()
    return SAFETY_ROE.get(key, SAFETY_ROE["normal"])


def launch_roe_hint(*, safety_profile: str, approve_intrusive: bool) -> str:
    base = safety_roe_summary(safety_profile)
    if approve_intrusive:
        return f"{base} Launch includes pre-approved intrusive risk."
    return base


def list_safety_roe() -> Dict[str, str]:
    return dict(SAFETY_ROE)


def _decision_rows(engagement: Any) -> List[Dict[str, Any]]:
    if isinstance(engagement, dict):
        raw = engagement.get("decisions") or {}
        if isinstance(raw, dict):
            return [dict(row) for row in raw.values() if isinstance(row, dict)]
        return []
    if hasattr(engagement, "records"):
        return list(engagement.records("decisions"))
    return []


def _workspace_approvals(engagement: Any) -> List[str]:
    if hasattr(engagement, "remembered_approvals"):
        return list(engagement.remembered_approvals())
    return []


def governance_snapshot(
    engagement: Any,
    run_id: str,
    *,
    safety_profile: str = "",
    profile: str = "",
) -> Dict[str, Any]:
    """Operator decisions remembered for this run (audit-friendly summary)."""
    approvals: List[str] = []
    refusals = 0
    interventions = 0
    for row in _decision_rows(engagement):
        rid = str(row.get("run_id") or "")
        if rid and rid != run_id:
            continue
        interventions += 1
        intervention = str(row.get("intervention") or "")
        if intervention == "approve_risk":
            action = row.get("selected_action") if isinstance(row.get("selected_action"), dict) else {}
            approved_flag = row.get("approved") if row.get("approved") is not None else action.get("approved")
            if not approved_flag:
                continue
            risk = str(
                (row.get("extra") or {}).get("risk") or action.get("risk") or row.get("action_risk") or ""
            ).lower()
            if risk and risk not in approvals:
                approvals.append(risk)
        if intervention == "refusal":
            refusals += 1

    ws_approvals = _workspace_approvals(engagement)
    merged = list(dict.fromkeys(approvals + [a for a in ws_approvals if a]))
    return {
        "safety_profile": safety_profile or "normal",
        "mission_profile": profile or "",
        "roe_summary": safety_roe_summary(safety_profile or "normal"),
        "operator_approvals": merged,
        "operator_refusals": refusals,
        "operator_interventions": interventions,
        "risk_labels": {k: RISK_LABELS.get(k, k) for k in merged},
    }


def exploration_surface_stats(exploration: Mapping[str, Any]) -> Dict[str, int]:
    nodes = exploration.get("nodes") or []
    edges = exploration.get("edges") or []
    by_kind: Dict[str, int] = {}
    for row in nodes:
        if not isinstance(row, dict):
            continue
        kind = str(row.get("kind") or "node")
        by_kind[kind] = by_kind.get(kind, 0) + 1
    return {
        "nodes": len([n for n in nodes if isinstance(n, dict)]),
        "edges": len([e for e in edges if isinstance(e, dict)]),
        "by_kind": by_kind,
    }