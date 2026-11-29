#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Launch presets surfaced in KittyMission (and other mission-board clients)."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

DEFAULT_PROFILE = "bug-bounty"
DEFAULT_GOAL = "validate"

_BUILTIN_PRESETS: List[Dict[str, Any]] = [
    {
        "id": "web-bounty",
        "label": "Web bounty",
        "profile": "bug-bounty",
        "goal": "validate",
        "target_placeholder": "https://app.authorized.example",
        "hint": "OWASP parallel specialists under bug-bounty-safe catalog.",
    },
    {
        "id": "graphql",
        "label": "GraphQL audit",
        "profile": "graphql-audit",
        "goal": "validate",
        "target_placeholder": "https://api.authorized.example/graphql",
        "target_suffix": "/graphql",
        "hint": "Introspection, resolver authz, batching — web-graphql-abuse playbook.",
    },
    {
        "id": "api-rest",
        "label": "REST API",
        "profile": "api-security",
        "goal": "validate",
        "target_placeholder": "https://api.authorized.example/v1",
        "hint": "Auth, BOLA/IDOR, and injection on JSON APIs.",
    },
    {
        "id": "quick-check",
        "label": "Quick check",
        "profile": "quick",
        "goal": "validate",
        "target_placeholder": "https://target.authorized.example",
        "hint": "Light validation (read/active) when scope is tight.",
    },
]

_FEATURED_PROFILE_ORDER: tuple[str, ...] = (
    "bug-bounty",
    "graphql-audit",
    "api-security",
    "bug-bounty-safe",
    "attack-specialists",
    "api-review",
    "authenticated-audit",
    "quick",
    "safe-web",
    "passive",
    "discovery",
    "infra-discovery",
    "internal-lab",
    "owasp-web-parallel",
)


def mission_launch_presets(ui_config: Optional[Mapping[str, Any]] = None) -> List[Dict[str, Any]]:
    """Presets from extension config, else built-in list."""
    if isinstance(ui_config, Mapping):
        custom = ui_config.get("mission_presets")
        if isinstance(custom, list) and custom:
            out: List[Dict[str, Any]] = []
            for row in custom:
                if isinstance(row, dict) and row.get("id") and row.get("profile"):
                    out.append(dict(row))
            if out:
                return out
    return [dict(row) for row in _BUILTIN_PRESETS]


def ordered_profile_keys(available: Sequence[str]) -> List[str]:
    """Featured profiles first, then alphabetical remainder."""
    have = {str(k).strip().lower() for k in available}
    ordered: List[str] = []
    seen = set()
    for key in _FEATURED_PROFILE_ORDER:
        if key in have and key not in seen:
            ordered.append(key)
            seen.add(key)
    rest = sorted(k for k in have if k not in seen)
    return ordered + rest


def default_launch_options(ui_config: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
    cfg = ui_config if isinstance(ui_config, Mapping) else {}
    profile = str(cfg.get("default_profile") or DEFAULT_PROFILE).strip() or DEFAULT_PROFILE
    goal = str(cfg.get("default_goal") or DEFAULT_GOAL).strip() or DEFAULT_GOAL
    safety = str(cfg.get("default_safety_profile") or "normal").strip() or "normal"
    return {"profile": profile, "goal": goal, "safety_profile": safety}


__all__ = [
    "DEFAULT_GOAL",
    "DEFAULT_PROFILE",
    "default_launch_options",
    "mission_launch_presets",
    "ordered_profile_keys",
]