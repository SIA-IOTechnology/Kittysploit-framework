#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Wait until a WebSocket session transport is live again after agent reconnect."""

from kittysploit import *
from lib.post.websocket.session import WebSocketSessionMixin


class Module(Post, WebSocketSessionMixin):
    __info__ = {
        "name": "WebSocket Wait Reconnect",
        "description": (
            "Poll session transport until connected (or timeout) after a disconnect "
            "or listener reattach."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.WEBSOCKET,
        "tags": ["websocket", "gather", "post", "reconnect"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    timeout_seconds = OptInteger(120, "Max seconds to wait", False)
    poll_interval = OptFloat(1.0, "Seconds between checks", False)

    def run(self):
        sid = self._ws_sid()
        if not sid:
            print_error("session_id is required")
            return False
        if not self._ws_session():
            print_error("WebSocket session not found")
            return False

        if self.transport_is_alive():
            print_success("Transport already connected")
            return True

        timeout = max(1, int(self.timeout_seconds or 120))
        interval = max(0.2, float(self.poll_interval or 1.0))
        print_status(f"Waiting up to {timeout}s for reconnect (poll {interval}s)...")
        if self.wait_transport_connected(timeout=timeout, poll_interval=interval):
            info = self.get_websocket_connection_info()
            print_success("WebSocket transport is connected again")
            if info.get("host"):
                print_info(f"  peer: {info.get('host')}:{info.get('port')}")
            return True

        print_warning("Timeout — transport still down; check agent task and listener job")
        return False