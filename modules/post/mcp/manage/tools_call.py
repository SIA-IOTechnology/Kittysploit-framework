#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Invoke a single MCP tool via tools/call on the active session."""

import json

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.mcp_jsonrpc import Mcp_jsonrpc
from lib.protocols.mcp.mcp_session_mixin import McpSessionMixin


class Module(Post, Http_client, Mcp_jsonrpc, McpSessionMixin):
    __info__ = {
        "name": "MCP Tool Call",
        "description": "Call one MCP tool by name with JSON arguments (authorized lab / approval required)",
        "author": "KittySploit Team",
        "session_type": [SessionType.MCP, SessionType.HTTP, SessionType.HTTPS],
        "tags": ["mcp", "invoke", "manage", "post"],
        "agent": {
            "risk": "critical",
            "approval_required": True,
            "effects": ["active_exploitation"],
            "chain": {"consumes_capabilities": ["mcp"]},
        },
    }

    tool_name = OptString("", "Tool name from tools/list", True)
    arguments = OptString("{}", "JSON object of tool arguments", False)
    mcp_jsonrpc_path = OptString("/mcp", "MCP JSON-RPC path", False)
    export_json = OptString("", "Optional loot path for full response", False)

    def run(self):
        name = str(self.tool_name or "").strip()
        if not name:
            print_error("tool_name is required")
            return False

        try:
            args = json.loads(str(self.arguments or "{}"))
        except json.JSONDecodeError as exc:
            print_error(f"Invalid arguments JSON: {exc}")
            return False
        if not isinstance(args, dict):
            print_error("arguments must be a JSON object")
            return False

        client = self.open_mcp()
        if not client.mcp_session_id and not client.handshake():
            print_warning("MCP handshake failed — attempting tools/call anyway")

        code, parsed = client.call_tool(name, args)
        text = Mcp_jsonrpc.mcp_result_text(parsed) or Mcp_jsonrpc.mcp_nested_command_output(parsed)

        print_info("=" * 80)
        print_status(f"tools/call -> {name} (HTTP {code})")
        if parsed and parsed.get("error"):
            print_error(json.dumps(parsed.get("error"), default=str))
            return False
        if text:
            print_info(text[:8000])
        else:
            print_info(json.dumps(parsed, indent=2, default=str)[:4000])

        if self.export_json and parsed:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(parsed, indent=2, default=str), quiet=True)
                print_success(f"Response -> {self.output_dir_path(relpath)}")

        return True