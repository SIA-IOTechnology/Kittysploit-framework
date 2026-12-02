#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Read-only Linux hardening checklist (Lynis-inspired categories).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class HardeningCheck:
    category: str
    check_id: str
    title: str
    command: str
    severity: str = "MEDIUM"
    warn_patterns: Tuple[str, ...] = ()
    fail_patterns: Tuple[str, ...] = ()
    ok_patterns: Tuple[str, ...] = ()


# fmt: off
LYNIS_STYLE_CHECKS: Tuple[HardeningCheck, ...] = (
    HardeningCheck(
        "SSH", "SSH-7408", "SSH PermitRootLogin",
        "grep -Ei '^\\s*PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null | tail -n3",
        severity="HIGH",
        fail_patterns=("permitrootlogin yes", "permitrootlogin without-password"),
        warn_patterns=("permitrootlogin",),
        ok_patterns=("permitrootlogin no",),
    ),
    HardeningCheck(
        "SSH", "SSH-7402", "SSH PasswordAuthentication",
        "grep -Ei '^\\s*PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null | tail -n3",
        severity="HIGH",
        fail_patterns=("passwordauthentication yes",),
        ok_patterns=("passwordauthentication no",),
    ),
    HardeningCheck(
        "AUTH", "AUTH-9230", "Password aging / login.defs",
        "grep -E '^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_WARN_AGE' /etc/login.defs 2>/dev/null",
        severity="MEDIUM",
        warn_patterns=("pass_max_days\\s+99999",),
    ),
    HardeningCheck(
        "AUTH", "AUTH-9328", "Accounts without password (shadow readable)",
        "awk -F: '($2==\"\" || $2==\"!\" || $2==\"*\") {print $1}' /etc/shadow 2>/dev/null | head -n 5",
        severity="CRITICAL",
        fail_patterns=("",),  # any output is fail — handled specially
    ),
    HardeningCheck(
        "KRNL", "KRNL-6000", "Kernel sysctl hardening",
        "sysctl -n kernel.randomize_va_space kernel.dmesg_restrict kernel.kptr_restrict "
        "kernel.yama.ptrace_scope fs.suid_dumpable 2>/dev/null",
        severity="MEDIUM",
        warn_patterns=("0",),
        ok_patterns=("1", "2", "3"),
    ),
    HardeningCheck(
        "NET", "NET-3015", "Promiscuous interfaces",
        "ip -o link 2>/dev/null | grep -i PROMISC || true",
        severity="LOW",
        warn_patterns=("promisc",),
    ),
    HardeningCheck(
        "NET", "NET-0177", "IPv4 forwarding",
        "sysctl -n net.ipv4.ip_forward net.ipv4.conf.all.forwarding 2>/dev/null",
        severity="MEDIUM",
        fail_patterns=("1",),
    ),
    HardeningCheck(
        "FILE", "FILE-7524", "World-writable directories (sample)",
        "find /tmp /var/tmp /dev/shm -xdev -type d -perm -0002 2>/dev/null | head -n 10",
        severity="MEDIUM",
        warn_patterns=("/tmp", "/var/tmp", "/dev/shm"),
    ),
    HardeningCheck(
        "FILE", "FILE-6362", "Sticky bit on world-writable dirs",
        "ls -ld /tmp /var/tmp 2>/dev/null",
        severity="MEDIUM",
        fail_patterns=("drwxrwxrwx",),
    ),
    HardeningCheck(
        "LOGG", "LOGG-2130", "Logging daemon",
        "command -v journalctl >/dev/null 2>&1 && systemctl is-active rsyslog 2>/dev/null; "
        "systemctl is-active systemd-journald 2>/dev/null; "
        "test -d /var/log/audit && echo audit_dir_present",
        severity="LOW",
        warn_patterns=("inactive", "failed"),
    ),
    HardeningCheck(
        "LOGG", "LOGG-2154", "auditd",
        "systemctl is-active auditd 2>/dev/null; test -f /etc/audit/auditd.conf && echo auditd_conf",
        severity="MEDIUM",
        warn_patterns=("inactive",),
        ok_patterns=("active", "auditd_conf"),
    ),
    HardeningCheck(
        "SECU", "FIRE-4512", "Host firewall",
        "command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | head -n 5; "
        "command -v iptables >/dev/null 2>&1 && iptables -L -n 2>/dev/null | head -n 8; "
        "command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -n 5",
        severity="MEDIUM",
        warn_patterns=("inactive", "status: inactive"),
    ),
    HardeningCheck(
        "SECU", "MAC-7871", "MAC frameworks",
        "command -v getenforce >/dev/null 2>&1 && getenforce 2>/dev/null; "
        "command -v aa-status >/dev/null 2>&1 && aa-status --enabled 2>/dev/null; "
        "test -d /sys/kernel/security/apparmor && echo apparmorfs",
        severity="LOW",
        ok_patterns=("enforcing", "Yes", "apparmorfs"),
        warn_patterns=("permissive", "disabled"),
    ),
    HardeningCheck(
        "USER", "USER-2602", "UID 0 accounts",
        "awk -F: '($3==0) {print $1}' /etc/passwd 2>/dev/null",
        severity="HIGH",
        warn_patterns=("root",),
    ),
    HardeningCheck(
        "ACCT", "ACCT-2754", "Automatic security updates hint",
        "test -f /etc/apt/apt.conf.d/20auto-upgrades && grep -i unattended /etc/apt/apt.conf.d/20auto-upgrades; "
        "test -f /etc/dnf/automatic.conf && grep -i apply_updates /etc/dnf/automatic.conf 2>/dev/null",
        severity="LOW",
        ok_patterns=("1", "yes", "true"),
    ),
    HardeningCheck(
        "CONT", "CONT-8102", "Container in chroot",
        "test -f /.dockerenv && echo dockerenv; test -f /run/.containerenv && echo containerenv; "
        "grep -E 'docker|kubepods|containerd' /proc/1/cgroup 2>/dev/null | head -n3",
        severity="INFO",
        warn_patterns=("docker", "kubepods", "container"),
    ),
)
# fmt: on


class HardeningAuditRunner:
    """Evaluate read-only checks from remote shell output."""

    def __init__(self, execute: Callable[[str], str]):
        self.execute = execute

    def run_all(self, checks: Optional[Tuple[HardeningCheck, ...]] = None) -> List[Dict[str, str]]:
        checks = checks or LYNIS_STYLE_CHECKS
        results: List[Dict[str, str]] = []
        for chk in checks:
            raw = (self.execute(chk.command) or "").strip()
            status = self._classify(chk, raw)
            results.append(
                {
                    "category": chk.category,
                    "id": chk.check_id,
                    "title": chk.title,
                    "status": status,
                    "severity": chk.severity,
                    "output_preview": raw[:400],
                }
            )
        return results

    def _classify(self, chk: HardeningCheck, output: str) -> str:
        low = output.lower()
        if chk.check_id == "AUTH-9328":
            return "FAIL" if output.strip() else "OK"
        if not output:
            return "SKIPPED"
        for pat in chk.fail_patterns:
            if pat and pat.lower() in low:
                return "FAIL"
        for pat in chk.warn_patterns:
            if pat.lower() in low:
                return "WARN"
        for pat in chk.ok_patterns:
            if pat.lower() in low:
                return "OK"
        return "INFO"