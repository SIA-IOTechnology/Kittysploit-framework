#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""QUIC 0-RTT / early-data posture vs classic TCP replay."""

from kittysploit import *
from lib.protocols.quic.quic_session_mixin import QuicSessionMixin


class Module(Post, QuicSessionMixin):
    __info__ = {
        "name": "QUIC Early Data Probe",
        "description": "Report TLS early-data hints and send a marker on the command stream",
        "author": "KittySploit Team",
        "session_type": SessionType.QUIC,
        "tags": ["quic", "0rtt", "early-data", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints"]},
    }

    send_marker = OptBool(True, "Send echo marker on command stream", False)

    def check(self):
        return self._session_is_quic()

    def run(self):
        if not self.check():
            print_error("QUIC session required")
            return False
        sid = self._session_id_value() if hasattr(self, "_session_id_value") else str(self.session_id or "")
        session = self.framework.session_manager.get_session(sid)
        data = dict(getattr(session, "data", None) or {})
        feats = data.get("quic_features") or {}

        print_info("=" * 80)
        print_status("QUIC early-data probe (vs TCP: no 0-RTT on raw TCP)")
        print_info(f"  listener early_data_lab: {feats.get('early_data_lab')}")
        snap = self.quic_transport_snapshot()
        if snap.get("tls_early_data") is not None:
            print_info(f"  tls early_data: {snap.get('tls_early_data')}")
        for key in ("command_stream_id", "version", "peer"):
            if snap.get(key) not in (None, ""):
                print_info(f"  {key}: {snap.get(key)}")

        if self.send_marker:
            client = self.open_quic()
            client.send_command("echo kittysploit-quic-early-data-probe")
            out = client.get_output(wait=0.8)
            if out.strip():
                print_info(f"  marker_reply: {out.strip()[:500]}")

        print_success("Early-data probe complete")
        return True