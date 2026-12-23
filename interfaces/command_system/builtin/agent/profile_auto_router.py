#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Infer mission profile from target URL/shape when the operator did not pick one."""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from interfaces.command_system.builtin.agent.goal_planner import normalize_goal
from interfaces.command_system.builtin.agent.mission_profiles import MISSION_PROFILES

_GRAPHQL_MARKERS = re.compile(
    r"(/graphql|/graphiql|/altair|/voyager|/playground|graphql)",
    re.I,
)
_API_MARKERS = re.compile(
    r"(/api(/|/v\d|/)|/rest/|/v[12]/|openapi\.json|swagger\.json|/swagger-ui|/redoc)",
    re.I,
)
_OT_HOST_HINTS = frozenset({"modbus", "plc", "hmi", "ics", "scada"})
_OT_PORTS = frozenset({102, 502, 2404, 44818, 20000, 47808})


def _split_target(target: str) -> Tuple[str, str, str, int]:
    raw = str(target or "").strip()
    if not raw:
        return "", "", "", 0
    if "://" not in raw and not raw.startswith("/"):
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", raw):
            raw = f"http://{raw}"
        elif ":" in raw and not raw.startswith("["):
            host_part, _, port_part = raw.rpartition(":")
            if port_part.isdigit():
                raw = f"http://{raw}"
            else:
                raw = f"https://{raw}"
        else:
            raw = f"https://{raw}"
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower().strip(".")
    path = (parts.path or "/").lower()
    port = int(parts.port or (443 if parts.scheme == "https" else 80 if parts.scheme == "http" else 0))
    blob = f"{host}{path}?{parts.query or ''}".lower()
    return host, path, blob, port


def infer_mission_profile_from_target(
    target: str,
    *,
    goal: str = "",
    reuse_proxy_auth: bool = False,
    expanded_surface: bool = False,
    shell_hunter: bool = False,
    until_session: bool = False,
) -> Tuple[str, str]:
    """
    Return ``(profile_name, reason)`` — always a key in ``MISSION_PROFILES``.
    """
    goal_n = normalize_goal(goal or "validate")
    host, path, blob, port = _split_target(target)

    if shell_hunter or until_session or goal_n in ("obtain-shell", "exploit", "post-auth"):
        if goal_n in ("obtain-shell", "exploit", "post-auth"):
            return "internal-lab", "exploit-class campaign goal"
        return "quick", "shell-hunter without forced internal-lab"

    if reuse_proxy_auth:
        return "authenticated-audit", "authenticated proxy cookies requested"

    if port in _OT_PORTS or any(token in host for token in _OT_HOST_HINTS):
        if "ot-safe" in MISSION_PROFILES:
            return "ot-safe", f"OT-style port/host ({port or host})"

    if _GRAPHQL_MARKERS.search(blob) or host.startswith("graphql."):
        return "graphql-audit", "GraphQL surface in URL"

    if _API_MARKERS.search(blob) or host.startswith("api.") or host.startswith("api-"):
        if goal_n in ("validate", "recon", "evidence-only"):
            return "api-review", "API/REST surface (validation goal)"
        return "api-security", "API/REST surface"

    if any(token in blob for token in ("/swagger", "/openapi", "redoc", "api-docs")):
        return "api-review", "OpenAPI/Swagger documentation path"

    if expanded_surface and host and "." in host:
        if "discovery" in MISSION_PROFILES:
            return "discovery", "expanded surface on domain target"

    if goal_n in ("validate", "recon", "evidence-only", "detection-validation"):
        return "quick", "default web validation"

    return "safe-web", "conservative default for open-ended goal"


def should_auto_route_profile(parsed: Any) -> bool:
    if bool(getattr(parsed, "no_auto_profile", False)):
        return False
    if bool(getattr(parsed, "no_easy_defaults", False)) and not str(getattr(parsed, "target", "") or "").strip():
        return False
    if bool(getattr(parsed, "resume", None)):
        return False
    explicit = str(getattr(parsed, "profile", "") or "").strip().lower()
    if explicit and explicit not in ("", "quick"):
        return False
    return bool(str(getattr(parsed, "target", "") or "").strip())


def apply_auto_mission_profile(parsed: Any) -> Optional[str]:
    """Mutate ``parsed.profile`` when inference beats generic ``quick``. Returns note or None."""
    if not should_auto_route_profile(parsed):
        return None
    profile, reason = infer_mission_profile_from_target(
        str(getattr(parsed, "target", "") or ""),
        goal=str(getattr(parsed, "goal", "") or ""),
        reuse_proxy_auth=bool(getattr(parsed, "reuse_proxy_auth", False)),
        expanded_surface=bool(getattr(parsed, "expanded_surface", False)),
        shell_hunter=bool(getattr(parsed, "shell_hunter", False)),
        until_session=bool(getattr(parsed, "until_session", False)),
    )
    if profile not in MISSION_PROFILES:
        profile = "quick"
    previous = str(getattr(parsed, "profile", "") or "").strip().lower()
    if profile == previous:
        return None
    if profile == "quick" and not previous:
        parsed.profile = "quick"
        return None
    parsed.profile = profile
    return f"auto profile: {profile} ({reason})"


def apply_auto_mission_profile_from_kb(
    state: Any,
    *,
    min_interval: bool = True,
) -> Optional[str]:
    """Mid-campaign profile bump when KB reveals GraphQL/API (optional hook)."""
    kb = getattr(state, "knowledge_base", None)
    if not isinstance(kb, Mapping) or kb.get("mission_profile_locked"):
        return None
    if str(getattr(state, "mission_profile", "") or "").strip().lower() in (
        "graphql-audit",
        "api-security",
        "api-review",
    ):
        return None
    hints = {str(h).lower() for h in (kb.get("tech_hints") or [])}
    endpoints = " ".join(str(e).lower() for e in (kb.get("discovered_endpoints") or [])[:40])
    blob = " ".join(sorted(hints)) + " " + endpoints
    target = str(getattr(state, "raw_target", "") or "")
    synthetic = f"{target} {blob}"
    profile, reason = infer_mission_profile_from_target(
        synthetic,
        goal=str(getattr(state, "campaign_goal", "") or ""),
        reuse_proxy_auth=bool(getattr(state, "reuse_proxy_auth", False)),
    )
    if profile not in ("graphql-audit", "api-review", "api-security"):
        return None
    setattr(state, "mission_profile", profile)
    kb["mission_profile_auto"] = profile
    return f"auto profile (KB): {profile} ({reason})"