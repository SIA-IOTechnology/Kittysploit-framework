#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Queue a harmless probe command on a DNS C2 session."""

import time
import uuid

from kittysploit import *
from lib.post.dns.session import DnsSessionMixin


class Module(Post, DnsSessionMixin):
    __info__ = {
        "name": "DNS C2 Channel Probe",
        "description": (
            "Queues a marker command (echo) on the DNS listener and waits briefly "
            "for new output — validates bidirectional channel health in lab."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.DNS,
        "tags": ["dns", "covert", "c2", "manage", "post"],
        "agent": {
            "risk": "active",
            "approval_required": True,
            "effects": ["network_probe"],
        },
    }

    wait_seconds = OptInteger(15, "Seconds to wait for agent poll after queueing", False)
    marker = OptString("", "Custom marker string (empty = random)", False)

    def run(self):
        if not self._dns_session():
            print_error("DNS session not found")
            return False

        marker = str(self.marker or "").strip() or f"KS_DNS_PROBE_{uuid.uuid4().hex[:8]}"
        command = f"echo {marker}"
        before = len(self.dns_get_output_lines(last_n=500))

        if not self.dns_queue_command(command):
            print_error("Could not queue command — is the DNS listener still running?")
            return False

        poll = self.dns_poll_fqdn()
        print_status(f"Queued: {command}")
        if poll:
            print_info(f"Agent should poll: {poll}")

        deadline = time.time() + max(3, int(self.wait_seconds or 15))
        seen = False
        while time.time() < deadline:
            lines = self.dns_get_output_lines(last_n=100)
            if len(lines) > before:
                for line in lines[before:]:
                    decoded = self.dns_decode_output_chunk(line)
                    if marker in decoded or marker in line:
                        seen = True
                        print_success(f"Probe echoed in output: {decoded or line}")
                        break
            if seen:
                break
            time.sleep(1)

        if not seen:
            print_warning(
                "No matching output yet — agent may be slow or offline; "
                "re-run post/dns/gather/session_status"
            )
            return False
        return True