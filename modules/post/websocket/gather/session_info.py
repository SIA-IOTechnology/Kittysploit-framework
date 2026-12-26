#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.post.websocket.session import WebSocketSessionMixin


class Module(Post, WebSocketSessionMixin):
    __info__ = {
        "name": "WebSocket Session Info",
        "description": "Summarize WebSocket reverse session peer and path metadata",
        "author": "KittySploit Team",
        "session_type": SessionType.WEBSOCKET,
        "tags": ["websocket", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    def run(self):
        info = self.get_websocket_connection_info()
        if not info:
            print_error("WebSocket session not found")
            return False
        session = self._ws_session()
        data = dict(getattr(session, "data", None) or {}) if session else {}
        print_info("=" * 80)
        print_status("WebSocket session")
        for key in ("host", "port", "path", "protocol"):
            if info.get(key) not in (None, ""):
                print_info(f"  {key}: {info.get(key)}")
        transport = data.get("transport_state") or "unknown"
        print_info(f"  transport_state: {transport}")
        if data.get("disconnected_at"):
            print_info(f"  disconnected_at: {data.get('disconnected_at')}")
        sid = self._ws_sid()
        conn = None
        fw = getattr(self, "framework", None)
        lid = data.get("listener_id")
        if fw and lid:
            listener = getattr(fw, "active_listeners", {}).get(lid)
            if listener and hasattr(listener, "_session_connections"):
                conn = listener._session_connections.get(sid)
        if conn is not None:
            inner = getattr(conn, "_inner", conn)
            alive = True
            if hasattr(inner, "open"):
                try:
                    alive = bool(inner.open)
                except Exception:
                    alive = False
            print_info(f"  connection: {type(conn).__name__} (alive={alive})")
            last = getattr(inner, "last_close_event", None)
            if isinstance(last, dict) and last.get("code") is not None:
                print_info(
                    f"  last_close: code={last.get('code')} reason={last.get('reason')!r} "
                    f"event={last.get('event')} at {last.get('iso')}"
                )
        else:
            print_warning("  connection: no listener transport registered for this session")
        if transport == "disconnected":
            print_info(
                "  hint: wait for agent reconnect or copy ws_agent.py (reconnect 120s) and restart listener"
            )
        print_success("WebSocket session info complete")
        return True