"""Microsoft SharePoint version header helpers."""

from __future__ import annotations

import re


def sharepoint_version_from_headers(headers: str) -> str | None:
    m = re.search(
        r"MicrosoftSharePointTeamServices:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)",
        headers or "",
        re.I,
    )
    return m.group(1) if m else None


def _ver_tuple(ver: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", ver or ""))


def _in_range(ver: str, low: tuple[int, ...], high: tuple[int, ...]) -> bool:
    t = _ver_tuple(ver)
    if len(t) < len(low):
        t = t + (0,) * (len(low) - len(t))
    return low <= t[: len(low)] <= high[: len(low)]


def sharepoint_vulnerable(ver: str, profile: str = "cve-2026-20963") -> bool:
    if profile == "cve-2026-20963":
        return (
            _in_range(ver, (16, 0, 0, 4351), (16, 0, 0, 5534))
            or _in_range(ver, (16, 0, 0, 10337), (16, 0, 0, 10416))
            or _in_range(ver, (16, 0, 0, 14326), (16, 0, 0, 19126))
        )
    if profile == "cve-2026-32201":
        return (
            _in_range(ver, (16, 0, 0, 4351), (16, 0, 0, 5547))
            or _in_range(ver, (16, 0, 0, 10337), (16, 0, 0, 10416))
            or _in_range(ver, (16, 0, 0, 14326), (16, 0, 0, 19724))
        )
    return False