#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Show recent WebSocket transport events from the operator JSONL log."""

from kittysploit import *
from lib.c2.websocket_diagnostics import tail_websocket_transport_log, websocket_transport_log_path
from lib.post.websocket.session import WebSocketSessionMixin


class Module(Post, WebSocketSessionMixin):
    __info__ = {
        "name": "WebSocket Transport Log Tail",
        "description": (
            "Display the latest entries from ~/.kittysploit/logs/websocket_transport.jsonl "
            "for this session (close codes, reattach, recv errors)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.WEBSOCKET,
        "tags": ["websocket", "gather", "post", "diagnostics"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    limit = OptInteger(40, "Number of log lines to show", False)
    all_sessions = OptBool(False, "Show log lines for all sessions, not only this one", False)

    def run(self):
        sid = self._ws_sid()
        if not sid:
            print_error("session_id is required")
            return False

        path = websocket_transport_log_path()
        filter_sid = "" if bool(self.all_sessions) else sid
        rows = tail_websocket_transport_log(filter_sid, limit=max(1, int(self.limit or 40)))

        print_info("=" * 80)
        print_status(f"WebSocket transport log: {path}")
        if not path.is_file():
            print_warning("Log file does not exist yet (no transport events recorded)")
            return True
        if not rows:
            scope = "all sessions" if filter_sid == "" else f"session {sid[:8]}"
            print_warning(f"No log rows for {scope}")
            return True

        for row in rows:
            iso = row.get("iso") or row.get("ts")
            event = row.get("event") or "?"
            code = row.get("code")
            reason = row.get("reason") or ""
            peer = row.get("peer") or ""
            detail = row.get("detail") or ""
            exc = row.get("exc") or ""
            bits = [f"{iso}", f"event={event}"]
            if code is not None:
                bits.append(f"code={code}")
            if reason:
                bits.append(f"reason={reason!r}")
            if exc:
                bits.append(f"({exc})")
            if peer:
                bits.append(f"peer={peer}")
            if detail:
                bits.append(detail)
            print_info("  " + " ".join(bits))

        print_success(f"Shown {len(rows)} log entr{'y' if len(rows) == 1 else 'ies'}")
        return True