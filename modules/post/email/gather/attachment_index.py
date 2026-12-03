#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Index recent email messages that contain attachments."""

from email import policy
from email.parser import BytesParser

from kittysploit import *
from modules.post.email.gather.inbox_search import Module as EmailSearchBase, _decode_mime_header


class Module(EmailSearchBase):
    __info__ = {
        "name": "Email Attachment Index",
        "description": "Scan recent messages for attachments and list filenames/types",
        "author": "KittySploit Team",
        "session_type": SessionType.EMAIL,
        "tags": ["email", "imap", "attachments", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["loot"]},
    }

    mailbox = OptString("", "Mailbox (empty = INBOX)", False)
    max_messages = OptInteger(40, "Max messages to scan", False)

    def run(self):
        data = self._connection_data()
        if not data:
            print_error("Email session connection data not found")
            return False
        mailbox = str(self.mailbox or data.get("mailbox") or "INBOX").strip()
        limit = max(5, int(self.max_messages or 40))
        conn = self._imap_connect(data)
        try:
            conn.select(mailbox, readonly=True)
            typ, msg_data = conn.search(None, "ALL")
            if typ != "OK" or not msg_data or not msg_data[0]:
                print_warning("Mailbox empty")
                return True
            uids = msg_data[0].split()[-limit:]
            found = 0
            print_info("=" * 80)
            print_status(f"Attachment index ({mailbox})")
            for uid in reversed(uids):
                typ, fetched = conn.fetch(uid, "(RFC822)")
                if typ != "OK" or not fetched:
                    continue
                msg = BytesParser(policy=policy.default).parsebytes(fetched[0][1])
                parts = []
                if msg.is_multipart():
                    for part in msg.walk():
                        filename = part.get_filename()
                        if filename:
                            parts.append(
                                f"{_decode_mime_header(filename)} ({part.get_content_type()})"
                            )
                if not parts:
                    continue
                found += 1
                subj = _decode_mime_header(msg.get("Subject", ""))
                print_info(f"  UID {uid.decode() if isinstance(uid, bytes) else uid}: {subj}")
                for p in parts:
                    print_info(f"      - {p}")
            print_success(f"Messages with attachments: {found}")
            return True
        finally:
            try:
                conn.logout()
            except Exception:
                pass