#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Scan recent mail for auto-forward / redirect header patterns."""

from email import policy
from email.parser import BytesParser

from kittysploit import *
from modules.post.email.gather.inbox_search import (
    Module as EmailSearchBase,
    _decode_mime_header,
    _email_body,
)

FORWARD_HINTS = (
    "auto-forward",
    "autoforward",
    "forwarding",
    "redirect",
    "delivered-to:",
    "x-forwarded",
    "resent-from",
    "mail-forward",
)


class Module(EmailSearchBase):
    __info__ = {
        "name": "Email Forwarding Hints",
        "description": (
            "Scan recent messages for subjects/headers/bodies suggesting "
            "mail forwarding or redirect rules (IMAP read-only)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.EMAIL,
        "tags": ["email", "imap", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    mailbox = OptString("", "Mailbox (empty = INBOX)", False)
    max_messages = OptInteger(50, "Messages to scan", False)

    def run(self):
        data = self._connection_data()
        if not data:
            print_error("Email session connection data not found")
            return False
        mailbox = str(self.mailbox or data.get("mailbox") or "INBOX").strip()
        limit = max(10, int(self.max_messages or 50))
        conn = self._imap_connect(data)
        try:
            conn.select(mailbox, readonly=True)
            typ, msg_data = conn.search(None, "ALL")
            if typ != "OK" or not msg_data or not msg_data[0]:
                print_warning("No messages")
                return True
            uids = msg_data[0].split()[-limit:]
            hits = 0
            print_info("=" * 80)
            print_status(f"Forwarding hints ({mailbox})")
            for uid in reversed(uids):
                typ, fetched = conn.fetch(uid, "(RFC822)")
                if typ != "OK" or not fetched:
                    continue
                msg = BytesParser(policy=policy.default).parsebytes(fetched[0][1])
                blob = " ".join(
                    [
                        _decode_mime_header(msg.get("Subject", "")),
                        str(msg.items()),
                        _email_body(msg)[:500],
                    ]
                ).lower()
                if not any(h in blob for h in FORWARD_HINTS):
                    continue
                hits += 1
                subj = _decode_mime_header(msg.get("Subject", ""))
                print_info(
                    f"  UID {uid.decode() if isinstance(uid, bytes) else uid}: {subj}"
                )
            print_success(f"Messages with forward/redirect hints: {hits}")
            return True
        finally:
            try:
                conn.logout()
            except Exception:
                pass