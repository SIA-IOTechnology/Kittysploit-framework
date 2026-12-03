#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Shared platform detection for post/shell/multi modules."""

from __future__ import annotations


def detect_shell_platform(cmd_run, target: str = "auto") -> str:
    """
    Return one of: windows, macos, unix.

    ``cmd_run`` is a callable(command) -> str output.
    """
    selected = str(target or "auto").strip().lower()
    if selected == "windows":
        return "windows"
    if selected in ("unix", "linux"):
        return "unix"
    if selected == "macos":
        return "macos"

    uname = (cmd_run("uname -s 2>/dev/null") or "").strip().lower()
    if "darwin" in uname:
        return "macos"
    if uname:
        return "unix"
    ver = (cmd_run("cmd /c ver 2>nul") or cmd_run("cmd /c ver") or "").lower()
    if "windows" in ver:
        return "windows"
    return "unix"