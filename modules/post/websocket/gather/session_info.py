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
        print_info("=" * 80)
        print_status("WebSocket session")
        for key in ("host", "port", "path", "protocol"):
            if info.get(key) not in (None, ""):
                print_info(f"  {key}: {info.get(key)}")
        try:
            conn = self.open_websocket()
            print_info(f"  connection: {type(conn).__name__}")
        except Exception as exc:
            print_warning(f"  connection: {exc}")
        print_success("WebSocket session info complete")
        return True