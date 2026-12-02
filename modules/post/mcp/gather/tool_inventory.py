#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enumerate MCP tools, resources, and prompts on an HTTP/MCP session."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.mcp_jsonrpc import Mcp_jsonrpc
from lib.protocols.mcp.mcp_session_mixin import McpSessionMixin


class Module(Post, Http_client, Mcp_jsonrpc, McpSessionMixin):
    __info__ = {
        "name": "MCP Tool Inventory",
        "description": (
            "Post-exploitation MCP survey: tools/list, resources/list, prompts/list "
            "over the active MCP or HTTP session."
        ),
        "author": "KittySploit Team",
        "session_type": [SessionType.MCP, SessionType.HTTP, SessionType.HTTPS],
        "tags": ["mcp", "llm", "ai", "post", "inventory"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "produces": ["risk_signals", "endpoints"],
            "chain": {
                "consumes_capabilities": ["auth_bypass", "mcp"],
                "suggested_followups": [
                    "post/mcp/gather/stdio_secret_leak",
                    "post/http/llm_prompt_injection_chain",
                ],
            },
        },
    }

    mcp_jsonrpc_path = OptString("/mcp", "MCP endpoint path", False)
    export_json = OptString("", "Optional loot path for JSON export", False)
    skip_handshake = OptBool(False, "Assume session already initialized", False)

    def check(self):
        self.apply_mcp_session_defaults()
        return bool(str(getattr(self.target, "value", self.target) or "").strip())

    def run(self):
        client = self.open_mcp()
        if not bool(self.skip_handshake) and not client.mcp_session_id:
            if not client.handshake():
                print_warning("MCP handshake failed — trying tools/list anyway")

        tools = client.tools_list()
        resources = client.resources_list()
        prompts = client.prompts_list()

        print_info("=" * 80)
        print_status(f"MCP tools: {len(tools)} | resources: {len(resources)} | prompts: {len(prompts)}")
        for tool in tools[:40]:
            name = tool.get("name") or "?"
            desc = str(tool.get("description") or "")[:80]
            print_info(f"  tool {name} — {desc}")
        for res in resources[:20]:
            print_info(f"  resource {res.get('uri') or res.get('name')}")
        for pr in prompts[:15]:
            print_info(f"  prompt {pr.get('name')}")

        payload = {"tools": tools, "resources": resources, "prompts": prompts}
        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if self.write_out_dir(relpath, json.dumps(payload, indent=2), quiet=True):
                print_success(f"Exported to {self.output_dir_path(relpath)}")

        self.mcp_tool_names_for_workflow = [t.get("name") for t in tools if t.get("name")]
        return self.module_result(success=True, data=payload)