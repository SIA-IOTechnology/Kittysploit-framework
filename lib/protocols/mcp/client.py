#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stateful MCP JSON-RPC client over HTTP (streamable + classic session headers)."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from lib.protocols.http.mcp_jsonrpc import Mcp_jsonrpc


class McpHttpClient(Mcp_jsonrpc):
    """MCP over HTTP — handshake, tools/resources enumeration, tool calls."""

    def __init__(
        self,
        http_request: Callable[..., Any],
        *,
        endpoint: str = "/mcp",
        message_endpoint: str = "",
        session_id: str = "",
        timeout: int = 15,
    ):
        self.http_request = http_request
        self.endpoint = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        self.message_endpoint = (message_endpoint or "").strip()
        self._session_id = (session_id or "").strip()
        self._mode: Optional[str] = None
        self._timeout = max(int(timeout or 15), 1)

    @property
    def mcp_session_id(self) -> str:
        return self._session_id

    def _post_path(self) -> str:
        if self.message_endpoint and self._session_id:
            q = self.message_endpoint
            if "sessionID" not in q and self._session_id:
                sep = "&" if "?" in q else "?"
                q = f"{q}{sep}sessionID={self._session_id}"
            return q
        return self.endpoint

    def _post(
        self,
        payload: dict,
        extra_headers: Optional[dict] = None,
        *,
        path: Optional[str] = None,
    ) -> Tuple[int, Optional[str], Optional[Dict[str, Any]]]:
        headers = dict(self.mcp_default_headers())
        headers["Accept-Encoding"] = "identity"
        if extra_headers:
            headers.update(extra_headers)
        response = self.http_request(
            method="POST",
            path=path or self._post_path(),
            json=payload,
            headers=headers,
            allow_redirects=False,
            timeout=self._timeout,
        )
        code = int(getattr(response, "status_code", 0) or 0) if response else 0
        session_id = None
        if response and getattr(response, "headers", None):
            session_id = response.headers.get("Mcp-Session-Id") or response.headers.get("mcp-session-id")
        parsed = self.mcp_parse_response(response) if response else None
        if session_id:
            self._session_id = session_id
        return code, session_id, parsed

    def handshake(self) -> bool:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "kittysploit", "version": "1.0"},
            },
        }
        code, sid, _parsed = self._post(payload)
        if code != 200:
            code, sid, _parsed = self._post(payload, {"MCP-Protocol-Version": "2026-07-28"})
            if code == 200:
                self._mode = "2026"
                return True
            return False
        if sid:
            self._mode = "classic"
        else:
            self._mode = "2026"
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        return True

    def rpc(
        self,
        method: str,
        params: Optional[dict] = None,
        *,
        rid: int = 1,
    ) -> Tuple[int, Optional[Dict[str, Any]]]:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            payload["params"] = params

        code, _sid, parsed = self._post(
            payload,
            {"MCP-Protocol-Version": "2026-07-28"},
        )
        if code == 200:
            return code, parsed

        if not self._session_id and not self.handshake():
            return code, parsed
        extra = {"Mcp-Session-Id": self._session_id} if self._session_id else {}
        code, _sid, parsed = self._post(payload, extra)
        return code, parsed

    def tools_list(self) -> List[Dict[str, Any]]:
        code, parsed = self.rpc("tools/list")
        if code != 200 or not isinstance(parsed, dict):
            return []
        tools = (parsed.get("result") or {}).get("tools") or []
        return [t for t in tools if isinstance(t, dict)]

    def resources_list(self) -> List[Dict[str, Any]]:
        code, parsed = self.rpc("resources/list")
        if code != 200 or not isinstance(parsed, dict):
            return []
        resources = (parsed.get("result") or {}).get("resources") or []
        return [r for r in resources if isinstance(r, dict)]

    def prompts_list(self) -> List[Dict[str, Any]]:
        code, parsed = self.rpc("prompts/list")
        if code != 200 or not isinstance(parsed, dict):
            return []
        prompts = (parsed.get("result") or {}).get("prompts") or []
        return [p for p in prompts if isinstance(p, dict)]

    def call_tool(self, name: str, arguments: Optional[dict] = None) -> Tuple[int, Optional[Dict[str, Any]]]:
        return self.rpc(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            rid=99,
        )