#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Summarize HTTP polling beacon session timing and listener overrides."""

import json

from kittysploit import *


class Module(Post):
    __info__ = {
        "name": "Polling Beacon Status",
        "description": (
            "Show poll interval, jitter, kill date, and per-session beacon_overrides "
            "for reverse HTTP polling implants."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.POLLING,
        "tags": ["polling", "http", "c2", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def _sid(self):
        sid = getattr(self, "session_id", "")
        return str(sid.value if hasattr(sid, "value") else sid or "").strip()

    def _session(self):
        sid = self._sid()
        if not sid or not self.framework:
            return None
        return self.framework.session_manager.get_session(sid)

    def _listener(self, session):
        lid = (session.data or {}).get("listener_id") if session else None
        if not lid:
            return None
        return getattr(self.framework, "active_listeners", {}).get(lid)

    def run(self):
        session = self._session()
        if not session:
            print_error("Polling session not found")
            return False
        data = dict(session.data or {})
        listener = self._listener(session)

        print_info("=" * 80)
        print_status("Polling beacon session")
        for key in (
            "client_id",
            "host",
            "user_agent",
            "last_seen",
            "poll_interval",
            "protocol",
            "url_prefix",
        ):
            if data.get(key) not in (None, ""):
                print_info(f"  {key}: {data.get(key)}")

        overrides = data.get("beacon_overrides") or {}
        if overrides:
            print_info(f"  beacon_overrides: {json.dumps(overrides, default=str)[:500]}")

        if listener:
            for opt in (
                "poll_interval",
                "jitter_percent",
                "kill_date",
                "working_hours",
                "user_agent",
                "stale_timeout",
            ):
                if hasattr(listener, opt):
                    val = getattr(listener, opt)
                    val = val.value if hasattr(val, "value") else val
                    if val not in (None, ""):
                        print_info(f"  listener.{opt}: {val}")

        print_success("Beacon status complete")
        return True