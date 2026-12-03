#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""DNS C2 session channel status and recent agent output."""

from kittysploit import *
from lib.post.dns.session import DnsSessionMixin


class Module(Post, DnsSessionMixin):
    __info__ = {
        "name": "DNS C2 Session Status",
        "description": (
            "Summarize DNS covert session metadata (domain, client_id, poll FQDN) "
            "and show recent output buffered by the listener."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.DNS,
        "tags": ["dns", "covert", "c2", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
        },
    }

    last_lines = OptInteger(30, "Recent output lines to display", False)
    decode_b64 = OptBool(True, "Try base64 decode on output lines", False)

    def check(self):
        if not self._dns_sid():
            print_error("session_id is required")
            return False
        if not self._dns_session():
            print_error("DNS session not found")
            return False
        return True

    def run(self):
        if not self.check():
            return False
        info = self.get_dns_channel_info()
        poll = self.dns_poll_fqdn()
        n = max(1, int(self.last_lines or 30))

        print_info("=" * 80)
        print_status("DNS C2 session")
        for key in ("client_id", "domain", "client_ip", "listener_type", "dual_tier"):
            val = info.get(key)
            if val not in (None, ""):
                print_info(f"  {key}: {val}")
        if poll:
            print_info(f"  poll FQDN: {poll}")
        lines = self.dns_get_output_lines(last_n=n)
        print_info("-" * 80)
        print_status(f"Buffered agent output ({len(lines)} line(s), showing up to {n})")
        if not lines:
            print_warning("No output in listener buffer yet — agent may not have checked in")
        else:
            for i, line in enumerate(lines, 1):
                text = line
                if self.decode_b64:
                    decoded = self.dns_decode_output_chunk(line)
                    if decoded != line:
                        text = f"{decoded} (raw: {line[:80]})"
                print_info(f"  [{i}] {text}")
        print_info("=" * 80)
        print_success("DNS session status complete")
        return True