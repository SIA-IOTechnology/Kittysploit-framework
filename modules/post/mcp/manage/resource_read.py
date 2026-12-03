#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Read one MCP resource by URI."""

import json

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.mcp_jsonrpc import Mcp_jsonrpc
from lib.protocols.mcp.mcp_session_mixin import McpSessionMixin


class Module(Post, Http_client, Mcp_jsonrpc, McpSessionMixin):
    __info__ = {
        "name": "MCP Resource Read",
        "description": "Fetch a resource via resources/read on the active MCP session",
        "author": "KittySploit Team",
        "session_type": [SessionType.MCP, SessionType.HTTP, SessionType.HTTPS],
        "tags": ["mcp", "resources", "gather", "post"],
        "agent": {"risk": "intrusive", "approval_required": True, "produces": ["loot"]},
    }

    resource_uri = OptString("", "Resource URI from resources/list", True)
    mcp_jsonrpc_path = OptString("/mcp", "MCP path", False)

    def run(self):
        uri = str(self.resource_uri or "").strip()
        if not uri:
            print_error("resource_uri is required")
            return False

        client = self.open_mcp()
        if not client.mcp_session_id and not client.handshake():
            print_warning("MCP handshake failed — trying resources/read anyway")

        code, parsed = client.rpc("resources/read", {"uri": uri}, rid=42)
        print_info("=" * 80)
        print_status(f"resources/read {uri} (HTTP {code})")
        if not parsed:
            print_error("Empty MCP response")
            return False
        if parsed.get("error"):
            print_error(json.dumps(parsed.get("error"), default=str))
            return False

        text = Mcp_jsonrpc.mcp_result_text(parsed)
        if text:
            print_info(text[:12000])
        else:
            print_info(json.dumps(parsed, indent=2, default=str)[:8000])
        return code == 200