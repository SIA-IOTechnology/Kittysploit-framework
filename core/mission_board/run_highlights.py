#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Operator-facing leads and LLM usage taken from an agent checkpoint."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping
from urllib.parse import urlsplit


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_NOISE_TECH = {
    "date", "text", "index", "location", "connection", "ot", "html", "upgrade",
    "robots", "sitemap", "content",
}
_NOISE_SIGNALS = {
    "bug_bounty_mission", "graphql_audit_mission", "owasp_web_parallel",
    "http_status_301", "active_web_probe_completed",
}
_PATH_BITS = (
    "admin", "login", "phpmyadmin", "pma", "webmail", "roundcube",
    "graphql", "swagger", "wp-json", "xmlrpc", "phpmyadmin",
)


def is_operator_lead(row: Mapping[str, Any]) -> bool:
    """True when a module result is worth showing, not a routine safe check."""
    status = str(row.get("status") or "").lower()
    severity = str(row.get("severity") or "").lower()
    message = str(row.get("message") or "").lower()
    if row.get("vulnerable") is True or status in {"detected", "vulnerable", "exploited"}:
        return True
    if severity in {"critical", "high", "medium"}:
        return True
    return any(token in message for token in ("secret", "authentication surface", "vulnerable", "leak"))


def highlights_from_state(state: Mapping[str, Any]) -> Dict[str, Any]:
    """Compact leads, surface, and whether the connected model was actually called."""
    state = state if isinstance(state, Mapping) else {}
    kb = state.get("knowledge_base") if isinstance(state.get("knowledge_base"), dict) else {}
    metrics = state.get("metrics") if isinstance(state.get("metrics"), dict) else {}
    plan = state.get("llm_plan") if isinstance(state.get("llm_plan"), dict) else {}

    leads: List[Dict[str, str]] = []
    seen = set()
    rows = state.get("results") if isinstance(state.get("results"), list) else []
    ranked = [row for row in rows if isinstance(row, dict) and is_operator_lead(row)]
    ranked.sort(key=lambda row: _SEV_RANK.get(str(row.get("severity") or "info").lower(), 5))
    for row in ranked:
        path = str(row.get("path") or "")
        message = str(row.get("message") or row.get("module") or path).strip()
        key = (path, message[:120])
        if key in seen:
            continue
        seen.add(key)
        leads.append({
            "title": message[:180],
            "severity": str(row.get("severity") or "info").lower(),
            "status": str(row.get("status") or ""),
            "module": path,
        })
        if len(leads) >= 8:
            break

    tech = [
        str(item) for item in (kb.get("tech_hints") or [])
        if str(item).lower() not in _NOISE_TECH
    ][:6]
    signals = [
        str(item) for item in (kb.get("risk_signals") or [])
        if str(item) not in _NOISE_SIGNALS
    ][:8]
    logins = [str(item) for item in (kb.get("login_paths") or [])][:6]
    endpoints = []
    for raw in kb.get("discovered_endpoints") or []:
        path = str(raw or "")
        low = path.lower()
        if any(bit in low for bit in _PATH_BITS):
            endpoints.append(path)
        if len(endpoints) >= 8:
            break

    calls = int(metrics.get("llm_calls") or 0)
    model = str(state.get("llm_model") or "").strip()
    connected = bool(state.get("llm_local") or model)
    rationale = str(plan.get("rationale") or "").strip()
    if rationale.lower() in {"", "no llm plan generated."}:
        rationale = ""
    if not connected:
        label, tone = "LLM off", "off"
    elif calls <= 0:
        label = f"LLM {model} · not called" if model else "LLM connected · not called"
        tone = "idle"
    else:
        label = f"LLM {model} · {calls} call" + ("" if calls == 1 else "s")
        tone = "on"
    host = (urlsplit(str(state.get("llm_endpoint") or "")).hostname or "").strip()

    return {
        "lead_count": len(leads),
        "check_count": len(rows),
        "leads": leads,
        "tech": tech,
        "signals": signals,
        "logins": logins,
        "endpoints": endpoints,
        "stop_reason": str(state.get("campaign_stop_reason") or ""),
        "llm": {
            "connected": connected,
            "model": model,
            "host": host,
            "calls": calls,
            "source": str(state.get("decision_source") or ""),
            "rationale": rationale[:220],
            "label": label,
            "tone": tone,
        },
    }
