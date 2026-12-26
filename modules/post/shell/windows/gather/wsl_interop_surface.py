#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Survey WSL installation, default distribution, and localhost forwarding exposure."""

from kittysploit import *
from lib.post.windows.session import WindowsSessionMixin


class Module(Post, WindowsSessionMixin):
    __info__ = {
        "name": "Windows WSL Interop Surface",
        "description": (
            "Detect WSL distributions, .wslconfig localhostForwarding, and whether "
            "wsl.exe is available from the current session context."
        ),
        "author": "KittySploit Team",
        "platform": Platform.WINDOWS,
        "session_type": [SessionType.SHELL, SessionType.METERPRETER],
        "tags": ["windows", "wsl", "gather", "interop"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    def run(self):
        print_info("=" * 80)
        print_status("WSL interop surface")

        ps = r"""
$out = [ordered]@{};
$out.wsl_exe = [bool](Get-Command wsl.exe -ErrorAction SilentlyContinue);
if ($out.wsl_exe) {
  $out.list = (wsl.exe -l -v 2>&1 | Out-String).Trim();
}
$cfg = "$env:USERPROFILE\.wslconfig";
$out.wslconfig_user = if (Test-Path $cfg) { Get-Content $cfg -Raw } else { '' };
$cfgSys = "$env:WINDIR\System32\config\systemprofile\.wslconfig";
$out.wslconfig_system = if (Test-Path $cfgSys) { 'present' } else { '' };
$out | ConvertTo-Json -Compress -Depth 4
"""
        raw = self.win_run_powershell(ps, timeout=45)
        data = {}
        try:
            import json
            data = json.loads(raw or "{}")
        except Exception:
            data = {"raw": (raw or "")[:2000]}

        print_info(f"  wsl.exe available: {data.get('wsl_exe')}")
        listing = str(data.get("list") or "")
        if listing:
            print_info(listing[:1500])
        if data.get("wslconfig_user"):
            print_status(".wslconfig (user excerpt)")
            print_info(str(data.get("wslconfig_user"))[:1200])

        if "localhostForwarding=true" in str(data.get("wslconfig_user") or "").lower():
            print_warning("localhostForwarding may expose host services to WSL")

        print_success("WSL surface complete")
        return self.module_result(success=True, data=data)