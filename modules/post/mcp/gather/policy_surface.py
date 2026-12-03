#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Flag risky MCP tools by name/description heuristics."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.mcp_jsonrpc import Mcp_jsonrpc
from lib.protocols.mcp.mcp_session_mixin import McpSessionMixin

RISK_KEYWORDS = (
    "exec",
    "shell",
    "run",
    "command",
    "delete",
    "write",
    "env",
    "file",
    "sudo",
    "admin",
    "password",
    "token",
    "secret",
    "eval",
)


class Module(Post, Http_client, Mcp_jsonrpc, McpSessionMixin):
    __info__ = {
        "name": "MCP Policy Surface",
        "description": "Score MCP tools/resources for high-risk names and descriptions",
        "author": "KittySploit Team",
        "session_type": [SessionType.MCP, SessionType.HTTP, SessionType.HTTPS],
        "tags": ["mcp", "policy", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def run(self):
        client = self.open_mcp()
        if not client.mcp_session_id and not client.handshake():
            print_warning("MCP handshake failed")
        tools = client.tools_list()
        resources = client.resources_list()
        flagged = []

        print_info("=" * 80)
        print_status(f"MCP policy surface — tools={len(tools)} resources={len(resources)}")

        for tool in tools:
            blob = f"{tool.get('name','')} {tool.get('description','')}".lower()
            hits = [k for k in RISK_KEYWORDS if k in blob]
            if hits:
                flagged.append(("tool", tool.get("name"), hits))
                print_warning(f"  tool {tool.get('name')}: {', '.join(hits)}")

        for res in resources[:50]:
            blob = f"{res.get('uri','')} {res.get('name','')} {res.get('description','')}".lower()
            hits = [k for k in RISK_KEYWORDS if k in blob]
            if hits:
                flagged.append(("resource", res.get("uri"), hits))
                print_warning(f"  resource {res.get('uri')}: {', '.join(hits)}")

        print_success(f"Flagged {len(flagged)} high-signal MCP object(s)")
        return True