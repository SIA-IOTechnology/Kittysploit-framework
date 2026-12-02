#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AD CS ESC analysis helpers + Certipy subprocess mixin (operator tooling only)."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple


class AdcsEscAnalyzer:
    """Rank ESC findings from LDAP template / CA analysis."""

    def pick_template(
        self,
        findings: List[Dict[str, Any]],
        *,
        esc: str = "ESC1",
        prefer_template: str = "",
    ) -> Optional[Dict[str, str]]:
        esc = (esc or "ESC1").upper()
        wanted = (prefer_template or "").strip().lower()
        candidates = [f for f in findings or [] if str(f.get("esc") or "").upper() == esc]
        if wanted:
            for item in candidates:
                tpl = str(item.get("template") or "").lower()
                if tpl == wanted:
                    return item
        if not candidates:
            return None
        candidates.sort(key=lambda x: 0 if x.get("severity") == "high" else 1)
        return candidates[0]

    def summarize(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for item in findings or []:
            key = str(item.get("esc") or "unknown")
            counts[key] = counts.get(key, 0) + 1
        return counts


class CertipyPostMixin(AdcsEscAnalyzer):
    """Build and run Certipy CLI from module options (subprocess, no Python AD CS stack)."""

    def _opt(self, name: str, default: Any = "") -> Any:
        val = getattr(self, name, default)
        return getattr(val, "value", val) if hasattr(val, "value") else val

    def certipy_binary(self) -> str:
        binary = str(self._opt("certipy_binary", "certipy-ad") or "certipy-ad").strip()
        resolved = shutil.which(binary) if os.path.basename(binary) == binary else binary
        if not resolved or not os.path.isfile(resolved):
            raise FileNotFoundError(f"Certipy not found: {binary}")
        return resolved

    def certipy_base_argv(self) -> List[str]:
        domain = str(self._opt("domain", "") or "").strip()
        user = str(self._opt("username", "") or "").strip()
        password = str(self._opt("password", "") or "")
        dc_ip = str(self._opt("dc_ip", "") or "").strip()
        nt_hash = str(self._opt("nt_hash", "") or "").strip()
        kccache = str(self._opt("kccache", "") or "").strip()
        use_kerberos = bool(self._opt("use_kerberos", True))
        no_pass = bool(self._opt("no_pass", False))

        principal = user if "@" in user else (f"{user}@{domain}" if domain else user)
        argv = [self.certipy_binary()]
        if dc_ip:
            argv.extend(["-dc-ip", dc_ip])
        if use_kerberos:
            argv.append("-k")
        if no_pass:
            argv.append("-no-pass")
        if nt_hash and not password:
            argv.extend(["-hashes", nt_hash])
            if principal:
                argv.extend(["-username", principal])
        elif use_kerberos or no_pass:
            if principal:
                argv.extend(["-username", principal])
        else:
            argv.extend(["-u", principal, "-p", password])
        return argv

    def certipy_request_argv(
        self,
        *,
        ca: str,
        template: str,
        alt_upn: str = "",
        target: str = "",
    ) -> List[str]:
        argv = list(self.certipy_base_argv())
        argv.extend(["req", "-ca", ca.strip(), "-template", template.strip()])
        if target:
            argv.extend(["-target", target.strip()])
        if alt_upn:
            argv.extend(["-upn", alt_upn.strip()])
        return argv

    def run_certipy(
        self,
        argv: List[str],
        *,
        dry_run: bool = False,
        timeout: int = 180,
        env: Optional[dict] = None,
    ) -> Tuple[bool, str]:
        from core.output_handler import print_status

        print_status("Command: " + " ".join(shlex.quote(a) for a in argv))
        if dry_run:
            return True, ""
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        kccache = str(self._opt("kccache", "") or "").strip()
        if kccache:
            run_env["KRB5CCNAME"] = kccache
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=max(30, int(timeout or 180)),
            env=run_env,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return proc.returncode == 0, output