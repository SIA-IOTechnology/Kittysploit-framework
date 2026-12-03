#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Report QUIC implant connection metadata from the active session."""

from kittysploit import *
from lib.protocols.quic.quic_session_mixin import QuicSessionMixin


class Module(Post, QuicSessionMixin):
    __info__ = {
        "name": "QUIC Session Stats",
        "description": "Summarize QUIC C2 session connection state and buffered output",
        "author": "KittySploit Team",
        "session_type": SessionType.QUIC,
        "tags": ["quic", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "post/quic/gather/early_data_probe",
                    "post/quic/gather/migration_surface",
                    "post/quic/manage/stream_multiplex_test",
                    "post/quic/pivot/socks_over_stream",
                ],
            },
        },
    }

    def check(self):
        if not self._session_is_quic():
            print_error("This module requires an active QUIC session")
            return False
        return True

    def run(self):
        if not self.check():
            return False
        sid = str(getattr(self.session_id, "value", None) or self.session_id or "").strip()
        session = self.framework.session_manager.get_session(sid)
        data = dict(getattr(session, "data", None) or {})

        print_info("=" * 80)
        print_status("QUIC session stats")
        for key in ("host", "port", "listener_id", "implant_id"):
            if data.get(key) not in (None, ""):
                print_info(f"  {key}: {data.get(key)}")

        try:
            client = self.open_quic()
            proto = client.protocol
            print_info(f"  client_closed: {client.closed}")
            print_info(f"  command_stream_id: {getattr(proto, 'command_stream_id', None)}")
            buf = getattr(proto, "output_buffer", "") or ""
            print_info(f"  output_buffer_chars: {len(buf)}")
            if buf.strip():
                print_info(f"  output_preview: {buf.strip()[:500]}")
        except Exception as exc:
            print_warning(f"  client: {exc}")

        print_success("QUIC session stats complete")
        return True