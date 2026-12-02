#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resolve MCP HTTP endpoints from MCP or HTTP framework sessions."""

from __future__ import annotations

from typing import Any, Dict, Optional

from lib.protocols.mcp.client import McpHttpClient


class McpSessionMixin:
    """Apply session host/MCP paths and return a configured :class:`McpHttpClient`."""

    _mcp_client: Optional[McpHttpClient] = None

    def _session_id_value(self) -> str:
        if not hasattr(self, "session_id"):
            return ""
        session_id_attr = getattr(self, "session_id")
        if hasattr(session_id_attr, "value"):
            return str(session_id_attr.value or "").strip()
        return str(session_id_attr or "").strip()

    def _session_data(self) -> Dict[str, Any]:
        sid = self._session_id_value()
        if not sid or not getattr(self, "framework", None):
            return {}
        session = self.framework.session_manager.get_session(sid)
        if not session or not session.data:
            return {}
        return dict(session.data)

    def apply_mcp_session_defaults(self) -> None:
        """Map session data onto Http_client options when target is unset."""
        blob = self._session_data()
        if not blob:
            return
        host = str(blob.get("host") or blob.get("rhost") or blob.get("target") or "").strip()
        if host and hasattr(self, "target"):
            current = str(getattr(self.target, "value", self.target) or "").strip()
            if not current:
                try:
                    self.target = host
                except Exception:
                    pass
        if blob.get("port") and hasattr(self, "port"):
            try:
                self.port = int(blob.get("port"))
            except Exception:
                pass
        if blob.get("use_ssl") is not None and hasattr(self, "ssl"):
            try:
                self.ssl = bool(blob.get("use_ssl"))
            except Exception:
                pass
        elif blob.get("ssl") is not None and hasattr(self, "ssl"):
            try:
                self.ssl = bool(blob.get("ssl"))
            except Exception:
                pass
        if blob.get("mcp_jsonrpc_path") and hasattr(self, "mcp_jsonrpc_path"):
            self.mcp_jsonrpc_path = str(blob.get("mcp_jsonrpc_path"))

    def open_mcp(self) -> McpHttpClient:
        if self._mcp_client:
            return self._mcp_client
        self.apply_mcp_session_defaults()
        blob = self._session_data()
        endpoint = str(blob.get("mcp_endpoint") or blob.get("mcp_jsonrpc_path") or "/mcp")
        if hasattr(self, "mcp_jsonrpc_path"):
            opt = getattr(self.mcp_jsonrpc_path, "value", self.mcp_jsonrpc_path)
            if opt:
                endpoint = str(opt)
        message_path = str(blob.get("mcp_message_path") or blob.get("mcp_message_endpoint") or "")
        session_id = str(blob.get("mcp_session_id") or "")
        timeout = int(blob.get("mcp_timeout") or getattr(self, "timeout", 15) or 15)
        if hasattr(timeout, "value"):
            timeout = int(timeout.value or 15)
        client = McpHttpClient(
            self.http_request,
            endpoint=endpoint,
            message_endpoint=message_path,
            session_id=session_id,
            timeout=timeout,
        )
        if not session_id:
            client.handshake()
        self._mcp_client = client
        return client