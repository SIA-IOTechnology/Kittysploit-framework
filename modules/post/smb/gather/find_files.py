#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Recursive filename search on an SMB share (shallow depth limit)."""

from typing import List

from kittysploit import *
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Find Files",
        "description": "Search a share for filenames matching a substring (bounded recursion)",
        "author": "KittySploit Team",
        "session_type": SessionType.SMB,
        "tags": ["smb", "gather", "loot", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["loot"]},
    }

    share = OptString("C$", "Share to search", True)
    start_path = OptString("\\", "Starting directory", False)
    name_contains = OptString(".xml", "Filename substring (case-insensitive)", False)
    max_depth = OptInteger(4, "Maximum directory depth", False)
    max_hits = OptInteger(40, "Stop after this many matches", False)

    def _search(
        self,
        client,
        share: str,
        path: str,
        needle: str,
        depth: int,
        hits: List[str],
        limit: int,
        max_depth: int,
    ) -> None:
        if len(hits) >= limit or depth > max_depth:
            return
        for entry in client.list_path(share, path, quiet=True):
            if len(hits) >= limit:
                return
            name = entry.get("name") or ""
            if not name:
                continue
            child = f"{path.rstrip(chr(92))}\\{name}" if path != "\\" else f"\\{name}"
            if entry.get("is_dir"):
                self._search(client, share, child, needle, depth + 1, hits, limit, max_depth)
            elif needle in name.lower():
                hits.append(f"{share}:{child}")
                print_info(f"  match: {share}:{child}")

    def run(self):
        client = self.open_smb()
        share = str(self.share or "").strip().strip("\\")
        path = str(self.start_path or "\\")
        if not path.startswith("\\"):
            path = "\\" + path
        needle = str(self.name_contains or "").strip().lower()
        limit = max(1, int(self.max_hits or 40))
        max_depth = max(1, int(self.max_depth or 4))

        if not client.can_list_path(share, path):
            print_error(f"Cannot list {share}:{path}")
            return False

        hits: List[str] = []
        print_info("=" * 80)
        print_status(f"Searching {share}:{path} for *{needle}* (depth<={max_depth})")
        self._search(client, share, path, needle, 0, hits, limit, max_depth)
        print_success(f"Found {len(hits)} file(s)")
        return True