#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SMB / AD coercion chain router — ties LDAP AD CS intel to relay post modules.

Does not run attacks itself; resolves CA enrollment URLs and suggests the
appropriate relay/coercion modules when you hold SMB or shell access in-domain.
"""

from __future__ import annotations

from typing import List

from kittysploit import *
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "NTLM Coercion / Relay Chain Router",
        "description": (
            "From an SMB session, surface next-step modules for PetitPotam/AD CS relay "
            "and link to LDAP AD CS enumeration outputs."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.SMB,
        "tags": ["ad", "smb", "relay", "coercion", "adcs", "chain"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 1,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "consumes_capabilities": ["smb_access"],
                "suggested_followups": [
                    "post/smb/manage/ntlm_coerce",
                    "post/ldap/gather/adcs_templates",
                    "post/shell/windows/exploits/cve_2026_26128_smb_relay_privesc",
                    "post/ldap/manage/dcsync_hashes",
                ],
            },
        },
    }

    ldap_session_id = OptString("", "Optional LDAP session for CA host hints", False)
    relay_targets = OptString(
        "",
        "Comma-separated relay URLs (http://ca/certsrv/, mssql://host)",
        False,
    )

    def check(self):
        try:
            self.get_smb_connection()
            return True
        except Exception as exc:
            print_error(str(exc))
            return False

    def run(self):
        ca_hosts: List[str] = []
        ldap_sid = str(self.ldap_session_id or "").strip()
        if ldap_sid and self.framework:
            session = self.framework.session_manager.get_session(ldap_sid)
            if session and session.data and isinstance(session.data.get("adcs_ca_hosts"), list):
                ca_hosts = list(session.data["adcs_ca_hosts"])

        targets = [t.strip() for t in str(self.relay_targets or "").split(",") if t.strip()]
        if not targets and ca_hosts:
            targets = [f"http://{h}/certsrv/" for h in ca_hosts[:5]]

        print_info("=" * 80)
        print_status("Coercion / SMB relay chain planner")
        conn = self.get_smb_connection()
        host = getattr(conn, "remote_host", "") if conn else ""
        print_info(f"  SMB target: {host}")
        print_info("  Prerequisites: domain creds, listener IP, SMB signing posture on relay victim")

        if targets:
            print_info("-" * 80)
            print_status("Suggested relay targets")
            for url in targets:
                print_info(f"  {url}")

        print_info("-" * 80)
        print_status("Recommended modules (in order)")
        steps = [
            "post/smb/manage/ntlm_coerce  — native PetitPotam/DFSCoerce",
            "post/ldap/gather/adcs_templates  — ESC + CA hostnames",
            "post/shell/windows/exploits/cve_2026_26128_smb_relay_privesc  — ADIDNS + coercion + relay",
            "post/ldap/shadow_credentials_auto  — PKINIT after AD CS relay",
            "post/ldap/manage/dcsync_hashes  — if replication rights obtained",
        ]
        for step in steps:
            print_info(f"  -> {step}")

        return self.module_result(
            success=True,
            data={"relay_targets": targets, "ca_hosts": ca_hosts},
        )