#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Drain stale inbound WebSocket frames from the operator recv queue."""

from kittysploit import *
from lib.post.websocket.session import WebSocketSessionMixin


class Module(Post, WebSocketSessionMixin):
    __info__ = {
        "name": "WebSocket Drain Inbound",
        "description": (
            "Remove buffered inbound messages on the listener transport without sending "
            "commands (clears banners / stale output before interact)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.WEBSOCKET,
        "tags": ["websocket", "manage", "post"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    max_frames = OptInteger(64, "Maximum frames to drain", False)
    show_preview = OptBool(True, "Print a short preview of drained data", False)
    preview_chars = OptInteger(200, "Preview length per frame", False)

    def run(self):
        if not self._ws_session():
            print_error("WebSocket session not found")
            return False
        if not self.transport_is_alive():
            print_error("Transport is not connected")
            return False

        try:
            frames = self.drain_inbound_frames(
                max_frames=max(1, int(self.max_frames or 64)),
            )
        except RuntimeError as exc:
            print_error(str(exc))
            return False

        if not frames:
            print_success("Recv queue already empty")
            return True

        print_success(f"Drained {len(frames)} inbound frame(s)")
        if bool(self.show_preview):
            cap = max(40, int(self.preview_chars or 200))
            for i, raw in enumerate(frames, 1):
                text = raw.decode("utf-8", errors="replace").replace("\r", "").replace("\n", "\\n")
                if len(text) > cap:
                    text = text[:cap] + "..."
                print_info(f"  [{i}] {text}")
        return True