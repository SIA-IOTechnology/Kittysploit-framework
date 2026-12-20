#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Optional pycomm3 backend (pure Python, Linux/macOS/Windows)."""

from __future__ import annotations

from typing import List, Optional


def browse_tags_pycomm3(host: str, timeout: float = 5.0) -> Optional[List[str]]:
    try:
        from pycomm3 import LogixDriver
    except ImportError:
        return None

    try:
        with LogixDriver(host, timeout=timeout) as plc:
            tag_list = plc.get_tag_list()
    except Exception:
        return None

    names: List[str] = []
    for entry in tag_list or []:
        if isinstance(entry, dict):
            name = entry.get("tag_name") or entry.get("name")
        else:
            name = str(entry)
        if name and name not in names:
            names.append(str(name))
    return names


def read_tag_pycomm3(host: str, tag_name: str, timeout: float = 5.0):
    try:
        from pycomm3 import LogixDriver
    except ImportError:
        return None

    try:
        with LogixDriver(host, timeout=timeout) as plc:
            return plc.read(tag_name)
    except Exception:
        return None