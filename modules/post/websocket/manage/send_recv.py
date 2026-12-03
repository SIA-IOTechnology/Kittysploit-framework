#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Send a line on a WebSocket session and optionally read one response."""

import time

from kittysploit import *
from lib.post.websocket.session import WebSocketSessionMixin


class Module(Post, WebSocketSessionMixin):
    __info__ = {
        "name": "WebSocket Send/Recv",
        "description": "Send a UTF-8 payload frame and wait for one inbound message",
        "author": "KittySploit Team",
        "session_type": SessionType.WEBSOCKET,
        "tags": ["websocket", "manage", "post"],
        "agent": {"risk": "active", "approval_required": True},
    }

    message = OptString("echo kittysploit", "Text to send", True)
    wait_seconds = OptInteger(3, "Seconds to wait for a reply", False)

    def run(self):
        text = str(self.message or "").strip()
        if not text:
            print_error("message is empty")
            return False
        self.ws_send(text)
        print_status(f"Sent: {text}")
        deadline = time.time() + max(0.5, float(self.wait_seconds or 3))
        while time.time() < deadline:
            reply = self.ws_recv_line(timeout=1.0)
            if reply.strip():
                print_success(f"Reply: {reply.strip()[:4000]}")
                return True
            time.sleep(0.2)
        print_warning("No reply before timeout")
        return True