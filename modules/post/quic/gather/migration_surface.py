#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""QUIC connection migration / CID surface (NAT rebinding lab notes)."""

from kittysploit import *
from lib.protocols.quic.quic_session_mixin import QuicSessionMixin


class Module(Post, QuicSessionMixin):
    __info__ = {
        "name": "QUIC Migration Surface",
        "description": "Dump connection IDs and peer info for migration assessments (not TCP-stickiness)",
        "author": "KittySploit Team",
        "session_type": SessionType.QUIC,
        "tags": ["quic", "migration", "connection-id", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    def check(self):
        return self._session_is_quic()

    def run(self):
        if not self.check():
            return False
        snap = self.quic_transport_snapshot()
        print_info("=" * 80)
        print_status("QUIC migration surface")
        print_info("  TCP sessions bind to quad; QUIC may migrate when paths change (RFC 9000).")
        for key in sorted(snap.keys()):
            print_info(f"  {key}: {snap.get(key)}")
        print_success("Migration surface complete")
        return True