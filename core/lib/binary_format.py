#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Detect executable container format from file magic."""

from __future__ import annotations

from typing import Optional


def detect_binary_format(binary_path: str) -> Optional[str]:
    """Return ``elf``, ``pe``, or None."""
    try:
        with open(binary_path, "rb") as handle:
            magic = handle.read(4)
    except OSError:
        return None
    if magic.startswith(b"\x7fELF"):
        return "elf"
    if len(magic) >= 2 and magic[:2] == b"MZ":
        return "pe"
    return None