#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate MSSQL linked servers and RPC/outbound login mappings."""

from kittysploit import *
from lib.protocols.mssql.mssql_client import MSSQLClient


class Module(Post, MSSQLClient):
    __info__ = {
        "name": "MSSQL Linked Servers",
        "description": "List linked servers, providers, and login mappings for lateral movement planning",
        "author": "KittySploit Team",
        "session_type": SessionType.MSSQL,
        "tags": ["mssql", "linked-server", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def run(self):
        servers = self.execute_query(
            "SELECT s.server_id, s.name, s.product, s.provider, s.is_linked, "
            "s.is_remote_login_enabled, s.is_rpc_out_enabled "
            "FROM sys.servers s WHERE s.is_linked = 1 ORDER BY s.name"
        ) or []
        mappings = self.execute_query(
            "SELECT llm.server_id, srv.name AS server_name, llm.local_principal_id, "
            "llm.remote_name AS remote_login "
            "FROM sys.linked_logins llm "
            "INNER JOIN sys.servers srv ON srv.server_id = llm.server_id "
            "ORDER BY srv.name"
        ) or []

        print_info("=" * 80)
        print_status(f"Linked servers ({len(servers)})")
        for row in servers:
            print_info(
                f"  - {row.get('name')} product={row.get('product')} "
                f"rpc_out={row.get('is_rpc_out_enabled')} remote_login={row.get('is_remote_login_enabled')}"
            )

        print_info("-" * 80)
        print_status(f"Linked login mappings ({len(mappings)})")
        for row in mappings[:40]:
            print_info(
                f"  {row.get('server_name')}: remote_login={row.get('remote_login')} "
                f"local_principal_id={row.get('local_principal_id')}"
            )

        print_success("Linked server enumeration complete")
        return True