#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP HTTP listener — BIND session against a remote MCP JSON-RPC endpoint.
"""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.mcp.client import McpHttpClient


class Module(Listener, Http_client):
    __info__ = {
        "name": "MCP HTTP Listener",
        "description": (
            "Connect to an MCP server over HTTP/S, complete initialize handshake, "
            "and register an mcp session for post/mcp modules."
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.MCP,
        "protocol": "http",
        "references": ["https://modelcontextprotocol.io/"],
    }

    rhost = OptString("127.0.0.1", "MCP host", True)
    rport = OptPort(443, "HTTP port", True)
    use_ssl = OptBool(True, "Use HTTPS", False)
    path = OptString("/", "URL base path", False)
    mcp_jsonrpc_path = OptString("/mcp", "MCP JSON-RPC path", False)
    mcp_message_path = OptString("", "Optional message path (nginx-ui /mcp_message)", False)
    timeout = OptInteger(15, "HTTP timeout", False, advanced=True)

    def run(self):
        host = str(self.rhost or "").strip()
        port = int(self.rport or 443)
        use_ssl = bool(self.use_ssl)
        self.target = host
        self.port = port
        self.ssl = use_ssl

        endpoint = str(self.mcp_jsonrpc_path or "/mcp")
        client = McpHttpClient(
            self.http_request,
            endpoint=endpoint,
            message_endpoint=str(self.mcp_message_path or ""),
            timeout=int(self.timeout or 15),
        )
        print_status(f"Handshaking MCP at {host}:{port}{endpoint}")
        if not client.handshake():
            print_error("MCP initialize failed")
            return False

        print_success(f"MCP session ready (mcp-session-id={client.mcp_session_id or 'inline'})")
        additional_data = {
            "host": host,
            "port": port,
            "use_ssl": use_ssl,
            "ssl": use_ssl,
            "mcp_endpoint": endpoint,
            "mcp_jsonrpc_path": endpoint,
            "mcp_message_path": str(self.mcp_message_path or ""),
            "mcp_session_id": client.mcp_session_id,
            "path": str(self.path or "/"),
            "session_type": "mcp",
        }
        return (client, host, port, additional_data)