#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Shared helpers for workspace JSON mission stores."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from interfaces.command_system.builtin.agent.run_store import atomic_write_json


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stable_id(*parts: Any, prefix: str) -> str:
    raw = "|".join(str(part or "") for part in parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    token = str(prefix or "id").strip() or "id"
    return f"{token}_{digest}"


def save_json(path, document) -> None:
    atomic_write_json(path, dict(document))