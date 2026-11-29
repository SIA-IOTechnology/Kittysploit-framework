#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
GraphQL audit mission — parallel specialists + compound validation under bug-bounty-safe policy.

Profile: ``graphql-audit`` (see mission_profiles.py). Prioritizes GraphQL detect/abuse,
authz on resolvers, and API object-level checks without brute force or post-exploit.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Sequence

from interfaces.command_system.builtin.agent.owasp_mission import (
    apply_owasp_web_parallel_to_kb,
    apply_owasp_web_parallel_to_state,
    normalize_owasp_classes,
)

MISSION_PROFILE_NAME = "graphql-audit"
KB_MISSION_KEY = "graphql_audit_mission"
DEFAULT_FAN_OUT = 6
DEFAULT_CLASSES: tuple[str, ...] = ("auth", "authz", "injection")

GRAPHQL_MODULE_HINTS: tuple[str, ...] = (
    "graphql_detect",
    "graphql_abuse",
    "graphql_subscription",
    "graphql_get_method",
    "graphql_hasura",
    "graphql_apollo",
    "api_bola",
)

PREFERRED_PLAYBOOK_IDS: tuple[str, ...] = ("web-graphql-abuse",)


def build_graphql_audit_mission(
    *,
    classes: Optional[Sequence[str]] = None,
    fan_out: int = DEFAULT_FAN_OUT,
) -> Dict[str, Any]:
    selected = normalize_owasp_classes(classes or DEFAULT_CLASSES)
    return {
        "schema_version": "1.0",
        "enabled": True,
        "profile": MISSION_PROFILE_NAME,
        "classes": selected,
        "fan_out": max(1, min(int(fan_out or DEFAULT_FAN_OUT), 8)),
        "parallel_specialists": True,
        "compound_validation": True,
        "compound_specialist_fanout": True,
        "framework_expert": True,
        "discovery_hypotheses": True,
        "catalog_policy": "bug-bounty-safe",
        "graphql_specialist_required": True,
        "preferred_playbooks": list(PREFERRED_PLAYBOOK_IDS),
        "module_hints": list(GRAPHQL_MODULE_HINTS),
    }


def apply_graphql_audit_to_kb(
    kb: MutableMapping[str, Any],
    *,
    classes: Optional[Sequence[str]] = None,
    fan_out: int = DEFAULT_FAN_OUT,
) -> Dict[str, Any]:
    apply_owasp_web_parallel_to_kb(kb, classes=classes or DEFAULT_CLASSES, fan_out=fan_out, exploit=False)
    mission = build_graphql_audit_mission(classes=classes, fan_out=fan_out)
    kb[KB_MISSION_KEY] = mission
    kb["mission_profile_intent"] = MISSION_PROFILE_NAME
    kb["compound_validation_preferred"] = True
    planner = dict(kb.get("planner_intelligence") or {})
    planner.update({
        "graphql_audit": True,
        "framework_expert": True,
        "compound_validation": True,
        "domain_orchestrator": True,
        "specialist_llm": True,
        "specialists": "parallel",
        "graphql_agent": True,
    })
    kb["planner_intelligence"] = planner
    playbooks = dict(kb.get("playbook_planner") or {})
    playbooks["prefer_source"] = "bug-bounty"
    playbooks["enabled"] = True
    playbooks["prefer_ids"] = list(PREFERRED_PLAYBOOK_IDS)
    kb["playbook_planner"] = playbooks
    tech = list(kb.get("tech_hints") or [])
    for token in ("graphql", "api"):
        if token not in {str(t).lower() for t in tech}:
            tech.append(token)
    kb["tech_hints"] = tech
    signals = list(kb.get("risk_signals") or [])
    for token in (
        "graphql_audit_mission",
        "graphql",
        "graphql_surface_detected",
        "api",
        "owasp_web_parallel",
    ):
        if token not in {str(s).lower() for s in signals}:
            signals.append(token)
    kb["risk_signals"] = signals
    specialists = list(kb.get("priority_specialist_keys") or [])
    if "graphql_agent" not in {str(s) for s in specialists}:
        specialists.insert(0, "graphql_agent")
    kb["priority_specialist_keys"] = specialists
    return mission


def apply_graphql_audit_to_state(
    state: Any,
    *,
    classes: Optional[Sequence[str]] = None,
    fan_out: int = DEFAULT_FAN_OUT,
) -> Dict[str, Any]:
    apply_owasp_web_parallel_to_state(state, classes=classes or DEFAULT_CLASSES)
    kb = getattr(state, "knowledge_base", None)
    if not isinstance(kb, dict):
        kb = {}
        state.knowledge_base = kb
    mission = apply_graphql_audit_to_kb(kb, classes=classes, fan_out=fan_out)
    state.domain_orchestrator_enabled = True
    state.specialist_llm_enabled = True
    state.hierarchical_planner_enabled = True
    state.specialist_parallel_enabled = True
    state.specialist_sequential_enabled = False
    state.discovery_enabled = True
    if not getattr(state, "campaign_goal", None) or str(state.campaign_goal) == "recon":
        state.campaign_goal = "validate"
    return mission


def is_graphql_audit_mission(
    kb: Optional[Mapping[str, Any]] = None,
    *,
    mission_profile: str = "",
) -> bool:
    profile = str(mission_profile or "").strip().lower().replace("_", "-")
    if profile in {MISSION_PROFILE_NAME, "graphql_audit", "graphqlaudit"}:
        return True
    if not isinstance(kb, Mapping):
        return False
    mission = kb.get(KB_MISSION_KEY)
    return isinstance(mission, dict) and bool(mission.get("enabled"))


def filter_paths_for_graphql_audit(state: Any, paths: Sequence[str]) -> List[str]:
    """Prefer GraphQL-tagged module paths early in the queue when mission is active."""
    if not paths:
        return []
    kb = getattr(state, "knowledge_base", None)
    policy = getattr(state, "runtime_policy", None)
    profile = str(getattr(policy, "mission_profile", "") or "") if policy is not None else ""
    if not is_graphql_audit_mission(kb if isinstance(kb, dict) else None, mission_profile=profile):
        return list(paths)
    hints = tuple(h.lower() for h in GRAPHQL_MODULE_HINTS)
    ranked: List[str] = []
    rest: List[str] = []
    for raw in paths:
        path = str(raw or "").strip()
        if not path:
            continue
        low = path.lower()
        if any(h in low for h in hints):
            ranked.append(path)
        else:
            rest.append(path)
    return ranked + rest


__all__ = [
    "apply_graphql_audit_to_kb",
    "apply_graphql_audit_to_state",
    "build_graphql_audit_mission",
    "filter_paths_for_graphql_audit",
    "is_graphql_audit_mission",
]