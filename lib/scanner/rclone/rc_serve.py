"""Rclone remote-control (--rc-serve) helpers."""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import quote


def parse_version(ver: str) -> tuple[int, int, int] | None:
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", (ver or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def version_in_range(ver: str, *, low=(1, 46, 0), high=(1, 74, 2)) -> bool:
    t = parse_version(ver)
    if not t:
        return False
    return low <= t <= high


def fetch_rc_version(request: Callable[..., Any]) -> str | None:
    r = request(
        "POST",
        "/core/version",
        headers={"Content-Type": "application/json"},
        data="{}",
        allow_redirects=False,
    )
    if not r or int(r.status_code or 0) != 200:
        return None
    body = r.text or ""
    if '"decomposed"' not in body or '"goVersion"' not in body:
        return None
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None
    return str(data.get("version") or "")


def local_remote_url(abs_path: str) -> str:
    """Build rclone RC serve URL `[:local:/dir]/file` for an absolute path."""
    clean = (abs_path or "").strip().lstrip("/")
    if not clean:
        return "/%5B:local:%5D/"
    if "/" not in clean:
        return f"/%5B:local:%5D/{quote(clean, safe='')}"
    parent, leaf = clean.rsplit("/", 1)
    return f"/%5B:local:/{quote(parent, safe='/')}%5D/{quote(leaf, safe='')}"