#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Remote ``reg.exe`` helpers for Windows post modules."""

from __future__ import annotations

import re

from core.framework.base_module import BaseModule
from core.output_handler import *


class Registry(BaseModule):
    """Run registry queries through the active session shell."""

    def shell_registry_cmd(self, suffix: str) -> str:
        """Execute ``reg.exe`` with an argument suffix (without the ``reg`` prefix).

        Args:
            suffix: Arguments after ``reg``, e.g. ``query "HKLM\\..."``.

        Returns:
            Command stdout as a string.
        """
        cmd = "cmd.exe /c reg"
        rep = self.cmd_exec(f"{cmd} {suffix}")
        return rep or ""

    def registry_enumkeys(self, key: str):
        """List subkeys/values under a registry key via ``reg query``.

        Args:
            key: Full key path (e.g. ``HKLM\\SOFTWARE\\...``).

        Returns:
            Query output text, or ``False`` when ``reg`` reports an error.
        """
        rep = self.shell_registry_cmd(f'query "{key}"')
        if not rep or "Error" in rep:
            return False
        return rep

    def registry_getvalinfo(self, key: str, val: str):
        """Query a single value and return parsed metadata.

        Args:
            key: Registry key path.
            val: Value name.

        Returns:
            Dict with ``Raw`` (full output) and ``Data`` (parsed payload), or ``False``.
        """
        rep = self.shell_registry_cmd(f'query "{key}" /v "{val}"')
        if not rep or "Error" in rep:
            return False
        data = self._parse_reg_value_line(rep, val)
        return {"Raw": rep, "Data": data}

    @staticmethod
    def _parse_reg_value_line(text: str, val: str) -> str:
        """Extract the data field from ``reg query /v`` stdout."""
        val_l = val.lower()
        for line in text.splitlines():
            if val_l not in line.lower():
                continue
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) >= 3:
                return parts[-1].strip()
        match = re.search(r"REG_\w+\s+(.+)$", text, re.MULTILINE)
        return match.group(1).strip() if match else ""

    def registry_getvaldata(self, key: str, val: str):
        """Return only the data portion of a registry value.

        Args:
            key: Registry key path.
            val: Value name.

        Returns:
            Parsed data string, or ``None`` when the value is missing.
        """
        rep = self.registry_getvalinfo(key, val)
        if not rep:
            return None
        return rep.get("Data")