#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Find likely web roots on writable Samba shares (PHP/deploy chain)."""

from typing import List

from kittysploit import *
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin

WEB_HINTS = (
    "index.php",
    "index.html",
    ".htaccess",
    "wp-config.php",
    "composer.json",
    "public",
    "www",
    "html",
    "htdocs",
)


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Linux Webroot Hunt",
        "description": (
            "On listable shares, flag paths that look like HTTP docroots to "
            "pair with post/smb/linux/deploy_php_webshell."
        ),
        "author": "KittySploit Team",
        "platform": Platform.LINUX,
        "session_type": SessionType.SMB,
        "tags": ["smb", "samba", "linux", "webshell", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["endpoints"],
            "chain": {
                "suggested_followups": ["post/smb/linux/deploy_php_webshell"],
            },
        },
    }

    shares = OptString("", "Comma-separated shares (empty = all listable)", False)
    max_depth = OptInteger(3, "Search depth per share", False)

    def _walk(
        self,
        client,
        share: str,
        path: str,
        depth: int,
        max_depth: int,
        hits: List[str],
    ) -> None:
        if depth > max_depth:
            return
        for entry in client.list_path(share, path, quiet=True):
            name = (entry.get("name") or "").lower()
            if not name:
                continue
            child = f"{path.rstrip(chr(92))}\\{name}" if path != "\\" else f"\\{name}"
            if name in WEB_HINTS or name.endswith(".php"):
                hits.append(f"{share}:{child}")
                print_info(f"  hint: {share}:{child}")
            if entry.get("is_dir") and name not in (".", ".."):
                self._walk(client, share, child, depth + 1, max_depth, hits)

    def run(self):
        client = self.open_smb()
        custom = [s.strip() for s in str(self.shares or "").split(",") if s.strip()]
        share_list = custom or client.list_shares()
        max_depth = max(1, int(self.max_depth or 3))
        hits: List[str] = []

        print_info("=" * 80)
        print_status("Webroot hunt")
        for share in share_list:
            if share == "IPC$":
                continue
            if not client.can_list_path(share, "\\"):
                continue
            print_info(f"  scanning {share}")
            self._walk(client, share, "\\", 0, max_depth, hits)

        sid = str(getattr(self, "session_id", "") or "").strip()
        if sid and hits and self.framework:
            self.framework.session_manager.update_session_data(sid, {"webroot_hints": hits[:50]})

        print_success(f"Webroot hints: {len(hits)}")
        return True