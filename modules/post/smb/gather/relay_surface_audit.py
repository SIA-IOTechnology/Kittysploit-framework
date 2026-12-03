#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""SMB signing / null-session / relay surface audit from session target."""

import json

from kittysploit import *
from lib.protocols.smb.relay_audit import audit_smb_relay_surface
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Relay Surface Audit",
        "description": (
            "Scores NTLM relay surface: SMB signing mode, null session, SMBv1 "
            "on the host tied to the SMB session (or rhost)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.SMB,
        "tags": ["smb", "relay", "gather", "post", "ad"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": [
                    "post/smb/gather/signing_matrix",
                    "post/smb/manage/relay_campaign_plan",
                    "post/smb/manage/ntlm_coerce",
                    "post/smb/manage/relay_coercion_router",
                ]
            },
        },
    }

    export_json = OptString("", "Optional loot JSON", False)

    def run(self):
        info = self.get_smb_connection_info()
        host = str(info.get("host") or self._opt_value("rhost") or "").strip()
        if not host:
            print_error("SMB host not found in session or options")
            return False
        port = int(info.get("port") or self._opt_value("rport") or 445)
        timeout = float(self._opt_value("timeout") or 3)

        report = audit_smb_relay_surface(host, port=port, timeout=timeout)
        print_info("=" * 80)
        print_status(f"Relay surface {host}:{port} risk={report.get('risk_level')} score={report.get('risk_score')}")
        print_info(f"  signing: {report.get('signing_status')}")
        print_info(f"  null_session: {report.get('null_session')}")
        print_info(f"  smbv1: {report.get('smbv1_enabled')}")
        for finding in report.get("findings") or []:
            print_warning(f"  [{finding.get('severity')}] {finding.get('type')}: {finding.get('description')}")

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(report, indent=2), quiet=True)
                print_success(f"Exported -> {self.output_dir_path(relpath)}")

        return True