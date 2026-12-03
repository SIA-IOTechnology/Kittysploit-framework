#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate SMB shares on an active session."""

import json

from kittysploit import *
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Enumerate Shares",
        "description": "List shares, comments, and optional top-level entries for an SMB session",
        "author": "KittySploit Team",
        "session_type": SessionType.SMB,
        "tags": ["smb", "windows", "gather", "shares", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals", "endpoints"],
            "chain": {
                "suggested_followups": [
                    "post/smb/linux/gather/samba_fingerprint",
                    "post/smb/gather/writable_shares",
                    "post/smb/gather/gpp_sysvol_hunt",
                ]
            },
        },
    }

    enumerate_contents = OptBool(False, "List top-level files per readable share", False)
    store_results = OptBool(True, "Store share list in session.data", False)
    export_json = OptString("", "Optional loot JSON path", False)

    def run(self):
        client = self.open_smb()
        info = self.get_smb_connection_info()
        records = []
        try:
            share_objs = client.conn.listShares(timeout=client.timeout)
        except Exception as exc:
            print_error(f"listShares failed: {exc}")
            return False

        print_info("=" * 80)
        print_status(f"SMB shares on {info.get('host')} as {info.get('domain')}\\{info.get('username')}")
        for share in share_objs:
            name = (share.name or "").rstrip("\x00").strip()
            if not name:
                continue
            comments = (getattr(share, "comments", "") or "").strip()
            admin = name.endswith("$")
            readable = client.can_list_path(name, "\\")
            rec = {
                "name": name,
                "comments": comments,
                "admin_share": admin,
                "readable": readable,
            }
            records.append(rec)
            flag = "RW?" if readable else "no list"
            print_info(f"  - {name} admin={admin} list={readable} {comments!r}")

            if self.enumerate_contents and readable and name != "IPC$":
                entries = client.list_path(name, "\\")
                for entry in entries[:15]:
                    kind = "dir" if entry.get("is_dir") else "file"
                    print_info(f"      [{kind}] {entry.get('name')}")

        if self.store_results:
            sid = str(getattr(self, "session_id", "") or "").strip()
            if sid and self.framework and hasattr(self.framework, "session_manager"):
                self.framework.session_manager.update_session_data(
                    sid, {"shares": records, "smb_share_enum": True}
                )

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(records, indent=2), quiet=True)
                print_success(f"Exported -> {self.output_dir_path(relpath)}")

        print_success(f"Enumerated {len(records)} share(s)")
        return True