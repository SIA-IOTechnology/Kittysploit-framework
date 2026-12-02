#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resolve exploit/auxiliary follow-ups linked from scanner module metadata."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

# Actionable modules (not another passive scanner pass).
FOLLOWUP_PREFIXES = ("exploit/", "exploits/", "auxiliary/", "post/")


def is_followup_path(path: str) -> bool:
    cleaned = str(path or "").strip().lower()
    if not cleaned or cleaned.startswith("scanner/"):
        return False
    return cleaned.startswith(FOLLOWUP_PREFIXES)


def followup_paths_from_info(info: Optional[Dict[str, Any]]) -> List[str]:
    """Collect linked modules from a module ``__info__`` dict."""
    if not isinstance(info, dict):
        return []

    found: List[str] = []
    seen: Set[str] = set()

    def add(raw: Any) -> None:
        cleaned = str(raw or "").strip()
        if not cleaned or cleaned in seen or not is_followup_path(cleaned):
            return
        seen.add(cleaned)
        found.append(cleaned)

    single = info.get("module")
    if isinstance(single, str):
        add(single)

    for key in ("modules", "exploit_modules", "linked_modules"):
        block = info.get(key)
        if isinstance(block, str):
            add(block)
        elif isinstance(block, (list, tuple)):
            for entry in block:
                add(entry)

    agent = info.get("agent")
    if isinstance(agent, dict):
        chain = agent.get("chain")
        if isinstance(chain, dict):
            suggested = chain.get("suggested_followups") or []
            if isinstance(suggested, (list, tuple)):
                for entry in suggested:
                    add(entry)

    found.sort(
        key=lambda p: (
            0 if p.startswith(("exploit/", "exploits/")) else 1 if p.startswith("auxiliary/") else 2,
            p,
        )
    )
    return found


def merge_followup_paths(*groups: Optional[Sequence[str]]) -> List[str]:
    found: List[str] = []
    seen: Set[str] = set()
    for group in groups:
        if not group:
            continue
        for raw in group:
            cleaned = str(raw or "").strip()
            if not cleaned or cleaned in seen or not is_followup_path(cleaned):
                continue
            seen.add(cleaned)
            found.append(cleaned)
    return found


def resolve_followups_for_scanner(framework: Any, scanner_path: str) -> List[str]:
    """Load scanner catalog metadata and return actionable follow-up module paths."""
    path = str(scanner_path or "").strip()
    if not path or framework is None:
        return []
    loader = getattr(framework, "module_loader", None)
    if loader is None:
        return []
    try:
        module = loader.load_module(path, load_only=True, silent=True)
    except Exception:
        return []
    if module is None:
        return []
    info = getattr(module, "__info__", None)
    if isinstance(info, dict):
        return followup_paths_from_info(info)
    return []