#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""KittyRelay Cloud operator authentication (KSRL v3 + KSRA proof)."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Optional, Tuple

AUTH_MAGIC = "KSRA"
CLOUD_ROOM_RE = re.compile(r"^kn_[a-z0-9]{4,32}\.[A-Za-z0-9_-]{8,128}$")


def tenant_room_prefix(tenant_slug: str) -> str:
    slug = str(tenant_slug or "").strip().lower()
    if not slug or not re.fullmatch(r"[a-z0-9]{4,32}", slug):
        raise ValueError("invalid tenant slug")
    return f"kn_{slug}"


def cloud_room_token(tenant_slug: str, room_name: str) -> str:
    prefix = tenant_room_prefix(tenant_slug)
    room = str(room_name or "").strip()
    if not room:
        room = secrets.token_urlsafe(12).replace("-", "_")
    room = room.replace(".", "_")
    if room.startswith(f"{prefix}."):
        return room
    return f"{prefix}.{room}"


def split_cloud_room(token: str) -> Optional[Tuple[str, str]]:
    raw = str(token or "").strip()
    if not CLOUD_ROOM_RE.fullmatch(raw):
        return None
    tenant_part, room_part = raw.split(".", 1)
    slug = tenant_part[3:]  # drop kn_
    return slug, room_part


def auth_proof(api_key: str, role: str, room_token: str) -> str:
    key = str(api_key or "").encode("utf-8")
    msg = f"ksrl-v3|{role.strip().upper()}|{room_token.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_auth_proof(api_key: str, role: str, room_token: str, proof: str) -> bool:
    expected = auth_proof(api_key, role, room_token)
    supplied = str(proof or "").strip().lower()
    if not supplied:
        return False
    return hmac.compare_digest(expected, supplied)


def build_auth_line(api_key: str, role: str, room_token: str) -> bytes:
    proof = auth_proof(api_key, role, room_token)
    return f"{AUTH_MAGIC}:{proof}\n".encode("utf-8")


def parse_auth_line(line: str) -> str:
    raw = str(line or "").strip()
    if not raw.startswith(f"{AUTH_MAGIC}:"):
        raise ValueError("expected KSRA auth line")
    return raw.split(":", 1)[1].strip()