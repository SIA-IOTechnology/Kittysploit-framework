#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Canonical marketplace / registry server URL."""

from typing import Optional

# Marketplace CLI (login, install, publish) — accounts and tokens are issued here.
DEFAULT_REGISTRY_URL = "https://app.kittysploit.com"
# Cloud Reports API (separate product; do not use for `market login`).
DEFAULT_REPORTS_URL = "https://report.kittysploit.com"

# Older installs pointed at report/registry hosts; marketplace auth now lives on app.
_LEGACY_REGISTRY_URLS = frozenset({
    "https://report.kittysploit.com",
    "http://report.kittysploit.com",
    "https://registry.kittysploit.com",
    "http://registry.kittysploit.com",
})


def normalize_registry_url(url: Optional[str]) -> str:
    """Return a usable registry URL, rewriting retired KittySploit hosts."""
    cleaned = str(url or "").strip().rstrip("/")
    if not cleaned:
        return DEFAULT_REGISTRY_URL
    if cleaned.lower() in _LEGACY_REGISTRY_URLS:
        return DEFAULT_REGISTRY_URL
    return cleaned
