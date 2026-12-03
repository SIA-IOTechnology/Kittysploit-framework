#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate installed Windows updates / hotfixes (MSF enum_installed_patches style)."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from kittysploit import *

from lib.post.windows.session import WindowsSessionMixin

# High-signal KBs for exploit / AV evasion planning (extend as needed).
NOTABLE_KBS = {
    "KB5036893": "2024-04 cumulative (Win11) — common baseline",
    "KB5035845": "2024-03 cumulative (Win10/11)",
    "KB5030211": "2024-01 cumulative",
    "KB5026361": "2023-05 cumulative",
    "KB5000802": "PrintNightmare era patch cluster",
    "KB5004945": "CVE-2021-34527 PrintNightmare",
    "KB5005565": "Exchange / RCE cluster reference",
    "KB5002709": "Office / OLE defense-in-depth",
}


class Module(Post, WindowsSessionMixin):
    __info__ = {
        "name": "Windows Gather Installed Patches",
        "description": (
            "List installed hotfixes (Get-HotFix) with OS build context for exploit selection "
            "and AV/signature age heuristics."
        ),
        "author": "KittySploit Team",
        "platform": Platform.WINDOWS,
        "session_type": [SessionType.METERPRETER, SessionType.SHELL],
        "references": [
            "https://github.com/rapid7/metasploit-framework/blob/master/modules/post/windows/gather/enum_installed_patches.rb",
            "https://attack.mitre.org/techniques/T1082/",
        ],
        "tags": ["windows", "gather", "patches", "hotfix", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals", "tech_hints"],
            "chain": {
                "consumes_capabilities": ["shell"],
                "suggested_followups": [
                    "post/shell/windows/gather/defender_posture",
                    "post/shell/windows/gather/find_av_signature",
                    "post/shell/windows/gather/enum_system",
                ],
            },
        },
    }

    max_hotfixes = OptInteger(200, "Maximum hotfixes to return", False)
    include_optional = OptBool(True, "Include optional/notable KB hints in output", False)
    export_json = OptString("", "Save JSON report on controller", False)
    store_session = OptBool(True, "Store under session.data['installed_patches']", False)

    def _collect_script(self) -> str:
        max_h = int(self.max_hotfixes or 200)
        return rf"""
$ErrorActionPreference = 'SilentlyContinue'
$max = {max_h}

$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$hotfixes = Get-HotFix -ErrorAction SilentlyContinue |
    Sort-Object {{ $_.InstalledOn }} -Descending |
    Select-Object -First $max HotFixID, Description, InstalledOn, InstalledBy, Caption

if (-not $hotfixes) {{
    $hotfixes = @()
    try {{
        $qfe = Get-WmiObject -Class Win32_QuickFixEngineering -ErrorAction Stop |
            Sort-Object InstalledOn -Descending |
            Select-Object -First $max HotFixID, Description, InstalledOn, InstalledBy, Caption
        if ($qfe) {{ $hotfixes = @($qfe) }}
    }} catch {{}}
}}

$lastPatch = $null
if ($hotfixes -and $hotfixes.Count -gt 0) {{
    $lastPatch = $hotfixes[0].InstalledOn
}}

$report = [PSCustomObject]@{{
    Host = $env:COMPUTERNAME
    OsCaption = $os.Caption
    OsVersion = $os.Version
    OsBuild = $os.BuildNumber
    OsArch = $os.OSArchitecture
    LastHotfixInstalledOn = $lastPatch
    HotfixCount = @($hotfixes).Count
    Hotfixes = @($hotfixes)
}}

$report | ConvertTo-Json -Depth 6 -Compress
"""

    @staticmethod
    def _normalize_kb(hotfix_id: str) -> str:
        text = str(hotfix_id or "").strip().upper()
        if not text:
            return ""
        if not text.startswith("KB"):
            text = f"KB{text}"
        return text

    def _notable_hits(self, hotfixes: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        present = {self._normalize_kb(h.get("HotFixID")) for h in hotfixes}
        hits = []
        for kb, note in NOTABLE_KBS.items():
            key = self._normalize_kb(kb)
            hits.append({"kb": key, "present": key in present, "note": note})
        return hits

    def run(self):
        if not self.win_require_windows():
            return False
        if not self.win_require_powershell():
            return False

        print_info("=" * 60)
        print_status("Installed patches / hotfixes")

        raw = self.win_run_powershell(self._collect_script(), timeout=45)
        if not raw:
            print_warning("No output from hotfix collector")
            return False

        json_line = ""
        for line in reversed(raw.strip().splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                json_line = line
                break
        if not json_line:
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            json_line = m.group(0) if m else ""

        try:
            data = json.loads(json_line)
        except json.JSONDecodeError as exc:
            print_error(f"Failed to parse hotfix JSON: {exc}")
            print_info(raw[:2500])
            return False

        print_info(
            f"OS: {data.get('OsCaption', '?')} "
            f"build {data.get('OsBuild', '?')} ({data.get('OsVersion', '?')})"
        )
        print_info(f"Hotfixes reported: {data.get('HotfixCount', 0)}")
        if data.get("LastHotfixInstalledOn"):
            print_info(f"Latest hotfix date: {data['LastHotfixInstalledOn']}")

        hotfixes = data.get("Hotfixes") or []
        print_info("-" * 60)
        for row in hotfixes[:25]:
            print_info(
                f"  {row.get('HotFixID', '?')} "
                f"{row.get('Description', '')[:50]} "
                f"({row.get('InstalledOn', '')})"
            )
        if len(hotfixes) > 25:
            print_info(f"  ... {len(hotfixes) - 25} more")

        if bool(self.include_optional):
            hits = self._notable_hits(hotfixes)
            missing = [h for h in hits if not h["present"]]
            present = [h for h in hits if h["present"]]
            print_info("-" * 60)
            print_status("Notable KB reference (installed)")
            for h in present:
                print_success(f"  {h['kb']} — {h['note']}")
            if missing:
                print_warning("Notable KB reference (not seen in hotfix list — may be unpatched or renamed)")
                for h in missing[:12]:
                    print_warning(f"  {h['kb']} — {h['note']}")

        report = dict(data)
        report["notable_kb"] = self._notable_hits(hotfixes) if self.include_optional else []

        if bool(self.store_session):
            sid = self._win_sid()
            session = self.framework.session_manager.get_session(sid) if self.framework else None
            if session:
                blob = session.data if isinstance(session.data, dict) else {}
                blob["installed_patches"] = report
                session.data = blob

        out = str(self.export_json or "").strip()
        if out:
            try:
                with open(out, "w", encoding="utf-8") as handle:
                    json.dump(report, handle, indent=2)
                print_success(f"Exported to {out}")
            except OSError as exc:
                print_error(f"Export failed: {exc}")

        print_info("=" * 60)
        return True