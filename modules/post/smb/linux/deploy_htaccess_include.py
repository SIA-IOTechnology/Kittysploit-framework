#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Drop a harmless .htaccess marker on a writable share (lab persistence probe)."""

import os
import tempfile
import uuid

from kittysploit import *
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Linux .htaccess Marker",
        "description": (
            "Uploads a comment-only .htaccess to verify Apache/Samba share coupling "
            "in authorized labs (not a full RCE chain)."
        ),
        "author": "KittySploit Team",
        "platform": Platform.LINUX,
        "session_type": SessionType.SMB,
        "tags": ["smb", "samba", "apache", "manage", "post"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "effects": ["file_write"],
        },
    }

    share = OptString("public", "Writable share", True)
    remote_dir = OptString("\\", "Directory on share", False)
    cleanup = OptBool(True, "Delete marker after upload proof", False)

    def run(self):
        client = self.open_smb()
        share = str(self.share or "").strip().strip("\\")
        directory = str(self.remote_dir or "\\")
        if not directory.startswith("\\"):
            directory = "\\" + directory
        marker = f".htaccess.ks_{uuid.uuid4().hex[:6]}"
        remote = f"{directory.rstrip(chr(92))}\\{marker}" if directory != "\\" else f"\\{marker}"

        fd, local_path = tempfile.mkstemp(suffix=".htaccess")
        os.close(fd)
        try:
            with open(local_path, "w", encoding="utf-8") as fp:
                fp.write("# KittySploit lab marker — safe to delete\n")
            if not client.put_file(share, local_path, remote):
                return False
            print_success(f"Uploaded {share}:{remote}")
            if self.cleanup:
                client.delete_file(share, remote)
                print_info("Marker removed (cleanup)")
            return True
        finally:
            try:
                os.remove(local_path)
            except Exception:
                pass