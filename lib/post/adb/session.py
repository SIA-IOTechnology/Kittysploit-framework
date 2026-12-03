#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Shared helpers for Android (ADB) post modules."""

from __future__ import annotations

import re
import shlex
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from core.lib.adb_session_utils import get_adb_device_info


class AdbSessionMixin:
    """Resolve ppadb device + shell execution for ANDROID sessions."""

    def adb_session_id(self) -> str:
        sid = getattr(self, "session_id", "")
        return str(sid.value if hasattr(sid, "value") else sid or "").strip()

    def adb_device_info(self) -> Tuple[Optional[Any], Optional[str], Optional[Dict[str, Any]]]:
        device, serial, _port, data = get_adb_device_info(
            getattr(self, "framework", None),
            self.adb_session_id(),
        )
        return device, serial, data or {}

    def adb_run(self, command: str) -> str:
        if not command:
            return ""
        device, _serial, _data = self.adb_device_info()
        if device is not None and hasattr(device, "shell"):
            try:
                out = device.shell(command)
                return str(out or "")
            except Exception:
                pass
        if hasattr(self, "cmd_execute"):
            return str(self.cmd_execute(command) or "")
        return ""

    def adb_getprop(self, name: str) -> str:
        return self.adb_run(f"getprop {name}").strip()

    def adb_packages(
        self,
        *,
        third_party_only: bool = False,
        name_filter: str = "",
        limit: int = 50,
    ) -> List[str]:
        flag = " -3" if third_party_only else ""
        filt = str(name_filter or "").strip()
        if filt:
            cmd = f"pm list packages{flag} {filt}"
        else:
            cmd = f"pm list packages{flag}"
        raw = self.adb_run(cmd)
        packages: List[str] = []
        for line in raw.splitlines():
            m = re.match(r"package:(.+)", line.strip())
            if m:
                packages.append(m.group(1))
        cap = max(1, int(limit or 50))
        return packages[:cap]

    def adb_host_run(self, adb_args: str, *, timeout: int = 300) -> str:
        """Run the host `adb` CLI (backup, install, etc.), scoped to session serial."""
        device, serial, _data = self.adb_device_info()
        _ = device
        argv = ["adb"]
        if serial:
            argv.extend(["-s", str(serial)])
        argv.extend(shlex.split(str(adb_args or "")))
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=max(5, int(timeout)),
            )
            parts = [proc.stdout or "", proc.stderr or ""]
            return "".join(parts).strip()
        except FileNotFoundError:
            return "adb: command not found on operator host"
        except Exception as exc:
            return str(exc)

    def adb_pull(self, remote_path: str, local_path: str) -> bool:
        device, _serial, _data = self.adb_device_info()
        if device is None or not hasattr(device, "pull"):
            return False
        try:
            device.pull(remote_path, local_path)
            return True
        except Exception:
            return False

    @staticmethod
    def adb_lines_exported_markers(dump: str, kind: str) -> List[str]:
        """Return lines mentioning exported components (Provider/Activity/Service/Receiver)."""
        if not dump:
            return []
        kind_lower = kind.lower()
        hits: List[str] = []
        for ln in dump.splitlines():
            low = ln.lower()
            if kind_lower in low and (
                "exported=true" in low
                or (kind_lower in low and "android:exported" in low)
            ):
                hits.append(ln.strip())
            elif "exported=true" in low and kind_lower in dump[max(0, dump.find(ln) - 200) : dump.find(ln)]:
                hits.append(ln.strip())
        return hits

    @staticmethod
    def adb_chunk_exported(dump: str, header: str) -> List[str]:
        """Parse dumpsys package blocks (e.g. Provider {name}) with exported=true."""
        if not dump:
            return []
        pattern = re.compile(
            rf"^\s*{re.escape(header)}\s+(\S.*?)$",
            re.MULTILINE | re.IGNORECASE,
        )
        exported: List[str] = []
        for match in pattern.finditer(dump):
            start = match.start()
            block = dump[start : start + 2500]
            if "exported=true" in block.lower():
                name = match.group(1).strip()
                exported.append(f"{header} {name}")
        return exported