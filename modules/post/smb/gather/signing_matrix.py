#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Compare SMB signing posture across multiple relay victims."""

import json

from kittysploit import *
from lib.protocols.smb.relay_audit import audit_smb_relay_surface
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Signing Matrix",
        "description": (
            "Audit signing/null-session/SMBv1 for the session host plus extra "
            "comma-separated targets (relay victim shortlist)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.SMB,
        "tags": ["smb", "relay", "gather", "post", "ad"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {"suggested_followups": ["post/smb/manage/relay_campaign_plan"]},
        },
    }

    extra_hosts = OptString("", "Additional hosts (comma-separated)", False)
    port = OptPort(445, "SMB port", False)
    export_json = OptString("", "Loot JSON", False)

    def run(self):
        info = self.get_smb_connection_info()
        hosts = []
        primary = str(info.get("host") or "").strip()
        if primary:
            hosts.append(primary)
        for h in str(self.extra_hosts or "").split(","):
            h = h.strip()
            if h and h not in hosts:
                hosts.append(h)
        if not hosts:
            print_error("No hosts to audit")
            return False

        port = int(self.port or info.get("port") or 445)
        rows = []
        print_info("=" * 80)
        print_status("SMB signing matrix")
        for host in hosts:
            report = audit_smb_relay_surface(host, port=port, timeout=3.0)
            rows.append(report)
            print_info(
                f"  {host}: signing={report.get('signing_status')} "
                f"null={report.get('null_session')} risk={report.get('risk_level')}"
            )

        relayable = [
            r["host"]
            for r in rows
            if r.get("signing_status") in ("disabled", "enabled_not_required")
        ]
        if relayable:
            print_warning(f"Relay-friendly (signing weak): {', '.join(relayable)}")
        else:
            print_info("No weak-signing hosts in matrix")

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(rows, indent=2), quiet=True)

        return True