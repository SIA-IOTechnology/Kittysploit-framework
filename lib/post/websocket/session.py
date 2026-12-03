#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""WebSocket session helpers for post modules."""

from __future__ import annotations

import queue
import time
from typing import Any, Dict, Optional


class WebSocketSessionMixin:
    def _ws_sid(self) -> str:
        sid = getattr(self, "session_id", "")
        return str(sid.value if hasattr(sid, "value") else sid or "").strip()

    def _ws_session(self):
        sid = self._ws_sid()
        fw = getattr(self, "framework", None)
        if not sid or not fw or not hasattr(fw, "session_manager"):
            return None
        return fw.session_manager.get_session(sid)

    def get_websocket_connection_info(self) -> Dict[str, Any]:
        session = self._ws_session()
        if not session:
            return {}
        data = dict(getattr(session, "data", None) or {})
        return {
            "host": data.get("host", getattr(session, "host", "")),
            "port": data.get("port", getattr(session, "port", "")),
            "path": data.get("path", "/"),
            "protocol": data.get("protocol", "websocket"),
        }

    def open_websocket(self):
        session = self._ws_session()
        if not session:
            raise RuntimeError("WebSocket session not found")
        data = getattr(session, "data", None) or {}
        conn = data.get("connection")
        if conn and hasattr(conn, "sendall"):
            return conn
        fw = getattr(self, "framework", None)
        sid = self._ws_sid()
        lid = data.get("listener_id")
        if fw and lid:
            listener = getattr(fw, "active_listeners", {}).get(lid)
            if listener and hasattr(listener, "_session_connections"):
                conn = listener._session_connections.get(sid)
                if conn and hasattr(conn, "sendall"):
                    return conn
        raise RuntimeError("No live WebSocket connection on session")

    def ws_send(self, payload: bytes, *, newline: bool = True) -> bool:
        conn = self.open_websocket()
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        if newline and not payload.endswith(b"\n"):
            payload += b"\n"
        conn.sendall(payload)
        return True

    def ws_recv_line(self, timeout: float = 5.0) -> str:
        conn = self.open_websocket()
        if hasattr(conn, "_recv_queue"):
            try:
                data = conn._recv_queue.get(timeout=max(0.5, timeout))
                if data is None:
                    return ""
                if isinstance(data, bytes):
                    return data.decode("utf-8", errors="replace")
                return str(data)
            except queue.Empty:
                return ""
        if hasattr(conn, "recv"):
            data = conn.recv(65536)
            if isinstance(data, bytes):
                return data.decode("utf-8", errors="replace")
            return str(data or "")
        return ""