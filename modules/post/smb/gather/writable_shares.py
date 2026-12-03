#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Find SMB shares where the session can upload a probe file."""

import os
import tempfile
import uuid

from kittysploit import *
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Writable Share Probe",
        "description": (
            "Tests each listable share by uploading and deleting a tiny marker file "
            "(lab-safe write check)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.SMB,
        "tags": ["smb", "gather", "writable", "post"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "effects": ["file_write"],
            "produces": ["risk_signals"],
            "chain": {
                "produces_capabilities": ["file_write"],
                "suggested_followups": [
                    "post/smb/file/upload_file",
                    "post/smb/linux/deploy_php_webshell",
                ],
            },
        },
    }

    cleanup = OptBool(True, "Delete probe file after successful upload", False)
    share_filter = OptString("", "Test only shares matching this substring", False)

    def run(self):
        client = self.open_smb()
        filt = str(self.share_filter or "").strip().lower()
        marker = f"\\ks_write_probe_{uuid.uuid4().hex[:8]}.txt"
        writable = []

        fd, local_path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        try:
            with open(local_path, "w", encoding="utf-8") as fp:
                fp.write("kittysploit writable probe\n")

            shares = client.list_shares()
            print_info("=" * 80)
            print_status(f"Writable share probe ({len(shares)} share(s))")
            for share in shares:
                if share == "IPC$":
                    continue
                if filt and filt not in share.lower():
                    continue
                if not client.can_list_path(share, "\\"):
                    continue
                ok = client.put_file(share, local_path, marker)
                if not ok:
                    continue
                writable.append(share)
                print_success(f"  WRITABLE: {share}{marker}")
                if self.cleanup:
                    client.delete_file(share, marker)

            if writable:
                sid = str(getattr(self, "session_id", "") or "").strip()
                if sid and self.framework:
                    self.framework.session_manager.update_session_data(
                        sid, {"writable_shares": writable}
                    )
            else:
                print_warning("No writable shares confirmed via probe upload")

            print_success(f"Writable shares: {', '.join(writable) or '(none)'}")
            return True
        finally:
            try:
                os.remove(local_path)
            except Exception:
                pass