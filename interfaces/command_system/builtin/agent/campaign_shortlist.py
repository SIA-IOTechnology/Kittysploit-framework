#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Index search + pool merge for efficient, stack-aware campaign module selection."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from interfaces.command_system.builtin.agent.agent_constants import EXPANDED_SURFACE_MODULE_PREFIXES

_CAMPAIGN_CORE_PREFIXES: Tuple[str, ...] = ("scanner/", "auxiliary/scanner/")

_RISK_SEARCH_HINTS: Dict[str, str] = {
    "login_surface_detected": "login auth admin",
    "login_form_detected": "login bruteforce auth",
    "api_surface_detected": "api rest json swagger openapi",
    "graphql_detected": "graphql introspection",
    "sql": "sqli sql injection",
    "sqli": "sqli sql injection",
    "xss": "xss cross site",
    "lfi": "lfi path traversal",
    "ssrf": "ssrf server side request",
    "wordpress": "wordpress wp",
    "drupal": "drupal",
    "joomla": "joomla",
    "nextjs": "nextjs react nodejs",
    "citrix": "citrix netscaler adc",
    "forbidden_surface": "403 bypass",
    "http_403": "403 bypass",
}


def build_kb_search_query(
    kb: Mapping[str, Any],
    tech_hints: Optional[Sequence[str]] = None,
) -> str:
    """Compact query for ``search_modules_db`` from KB + hints."""
    tokens: List[str] = []
    seen: Set[str] = set()

    def add(raw: Any) -> None:
        text = str(raw or "").strip().lower()
        if len(text) < 2 or text in seen:
            return
        seen.add(text)
        tokens.append(text)

    for hint in list(tech_hints or [])[:10]:
        add(hint)
    if isinstance(kb, Mapping):
        for hint in list(kb.get("tech_hints") or [])[:10]:
            add(hint)
        conf = kb.get("tech_confidence") if isinstance(kb.get("tech_confidence"), dict) else {}
        for tech, score in conf.items():
            try:
                if float(score or 0) >= 0.5:
                    add(tech)
            except (TypeError, ValueError):
                continue
        for signal in list(kb.get("risk_signals") or [])[:12]:
            sig = str(signal or "").strip().lower()
            if not sig:
                continue
            add(sig)
            extra = _RISK_SEARCH_HINTS.get(sig)
            if extra:
                for part in extra.split():
                    add(part)
        goal = str(kb.get("planner_campaign_goal") or kb.get("campaign_goal") or "").lower()
        if goal in ("obtain-shell", "obtain_shell", "exploit"):
            add("rce shell exploit")
        elif goal in ("obtain-auth", "obtain_auth", "post-auth", "post_auth"):
            add("login auth credential sqli")

    return " ".join(tokens)[:220]


def campaign_path_allowed(path: str, *, expanded: bool) -> bool:
    low = str(path or "").strip().replace("\\", "/").lower()
    if not low:
        return False
    if any(low.startswith(p) for p in _CAMPAIGN_CORE_PREFIXES):
        return True
    if expanded and any(low.startswith(p) for p in EXPANDED_SURFACE_MODULE_PREFIXES):
        return True
    return False


def paths_from_index_search(
    framework: Any,
    query: str,
    *,
    limit: int = 28,
) -> List[str]:
    if framework is None or not str(query or "").strip():
        return []
    from core.module_search import ModuleSearchFilters

    paths: List[str] = []
    try:
        hits = framework.search_modules_db(
            ModuleSearchFilters(query=str(query).strip()[:220], limit=max(8, int(limit))),
        ) or []
    except Exception:
        return []
    seen: Set[str] = set()
    for row in hits:
        if not isinstance(row, dict):
            continue
        path = str(row.get("path") or row.get("module_path") or "").strip()
        if not path or path in seen:
            continue
        seen.add(path)
        paths.append(path)
    return paths


def merge_index_paths_into_pool(
    pool: Sequence[Mapping[str, Any]],
    index_paths: Sequence[str],
    catalog_svc: Any,
    *,
    expanded: bool = False,
) -> List[Dict[str, Any]]:
    """Prepend index hits not already in the pool (catalog-backed rows)."""
    existing: Set[str] = set()
    for row in pool or []:
        if isinstance(row, dict) and row.get("path"):
            existing.add(str(row["path"]))

    out: List[Dict[str, Any]] = []
    build_row = getattr(catalog_svc, "build_campaign_module_row", None)
    for raw in index_paths or []:
        path = str(raw or "").strip()
        if not path or path in existing:
            continue
        if not campaign_path_allowed(path, expanded=expanded):
            continue
        row: Optional[Dict[str, Any]] = None
        if callable(build_row):
            try:
                row = build_row(path)
            except Exception:
                row = None
        if not row:
            continue
        existing.add(path)
        out.append(row)

    for row in pool or []:
        if isinstance(row, dict) and row.get("path"):
            out.append(dict(row))
    return out