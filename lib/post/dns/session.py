#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Helpers for DNS covert-channel post modules."""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional


class DnsSessionMixin:
    """Resolve DNS C2 listener state from an active DNS session."""

    def _dns_sid(self) -> str:
        sid = getattr(self, "session_id", "")
        if hasattr(sid, "value"):
            sid = sid.value
        return str(sid or "").strip()

    def _dns_session(self):
        sid = self._dns_sid()
        fw = getattr(self, "framework", None)
        if not sid or not fw or not hasattr(fw, "session_manager"):
            return None
        return fw.session_manager.get_session(sid)

    def _dns_listener(self):
        session = self._dns_session()
        fw = getattr(self, "framework", None)
        if not session or not fw:
            return None
        data = getattr(session, "data", None) or {}
        listener_id = data.get("listener_id")
        if not listener_id:
            return None
        return getattr(fw, "active_listeners", {}).get(listener_id)

    def get_dns_channel_info(self) -> Dict[str, Any]:
        session = self._dns_session()
        if not session:
            return {}
        data = dict(getattr(session, "data", None) or {})
        info = {
            "session_id": self._dns_sid(),
            "domain": data.get("domain", ""),
            "client_id": data.get("client_id", ""),
            "client_ip": data.get("client_ip", data.get("host", "")),
            "listener_type": data.get("listener_type", data.get("protocol", "dns")),
            "protocol": data.get("protocol", "dns"),
        }
        listener = self._dns_listener()
        if listener:
            info["listener_name"] = getattr(listener, "__class__", type(listener)).__name__
            if hasattr(listener, "dual_tier"):
                try:
                    info["dual_tier"] = bool(getattr(listener.dual_tier, "value", listener.dual_tier))
                except Exception:
                    pass
        return info

    def dns_poll_fqdn(self) -> str:
        info = self.get_dns_channel_info()
        domain = str(info.get("domain") or "").strip().rstrip(".")
        client_id = str(info.get("client_id") or "").strip()
        if not domain or not client_id:
            return ""
        return f"poll.{client_id}.{domain}"

    def dns_get_output_lines(self, last_n: int = 50) -> List[str]:
        sid = self._dns_sid()
        listener = self._dns_listener()
        if not listener:
            session = self._dns_session()
            if session and isinstance(session.data, dict):
                buf = session.data.get("received_output") or session.data.get("output_buffer")
                if isinstance(buf, list):
                    return [str(x) for x in buf[-max(1, last_n) :]]
            return []
        if hasattr(listener, "get_output_lines"):
            return [str(x) for x in (listener.get_output_lines(sid, last_n=last_n) or [])]
        if hasattr(listener, "get_output"):
            text = listener.get_output(sid) or ""
            lines = [ln for ln in text.splitlines() if ln]
            return lines[-max(1, last_n) :]
        return []

    def dns_queue_command(self, command: str) -> bool:
        sid = self._dns_sid()
        cmd = str(command or "").strip()
        if not sid or not cmd:
            return False
        listener = self._dns_listener()
        if listener and hasattr(listener, "set_pending_command"):
            listener.set_pending_command(sid, cmd)
            return True
        if listener and hasattr(listener, "_pending_commands"):
            pending = listener._pending_commands
            if sid not in pending:
                pending[sid] = []
            pending[sid].append(cmd)
            return True
        session = self._dns_session()
        if session and isinstance(session.data, dict):
            queue = session.data.setdefault("pending_commands", [])
            if isinstance(queue, list):
                queue.append(cmd)
                return True
        return False

    def dns_decode_output_chunk(self, line: str) -> str:
        """Best-effort decode of base64 agent payloads in result.* queries."""
        text = str(line or "").strip()
        if not text:
            return ""
        try:
            return base64.b64decode(text, validate=False).decode("utf-8", errors="replace")
        except Exception:
            return text