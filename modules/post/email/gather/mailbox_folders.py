#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List IMAP mailboxes for an email reverse session."""

from kittysploit import *
from modules.post.email.gather.inbox_search import Module as EmailSearchBase


class Module(EmailSearchBase):
    __info__ = {
        "name": "Email Mailbox Folders",
        "description": "List IMAP folders and subscription status on the email session mailbox",
        "author": "KittySploit Team",
        "session_type": SessionType.EMAIL,
        "tags": ["email", "imap", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    subscribe_only = OptBool(False, "Show only subscribed folders", False)

    def run(self):
        data = self._connection_data()
        if not data:
            print_error("Email session connection data not found")
            return False
        conn = self._imap_connect(data)
        try:
            typ, mailboxes = conn.list()
            if typ != "OK" or not mailboxes:
                print_warning("No mailboxes returned")
                return True
            print_info("=" * 80)
            print_status("IMAP folders")
            for raw in mailboxes:
                line = raw.decode() if isinstance(raw, bytes) else str(raw)
                if self.subscribe_only and "\\Noselect" in line:
                    continue
                print_info(f"  {line}")
            print_success(f"Listed {len(mailboxes)} folder(s)")
            return True
        finally:
            try:
                conn.logout()
            except Exception:
                pass