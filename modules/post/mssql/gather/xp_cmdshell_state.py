#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Check whether xp_cmdshell is enabled and surface-advance configuration."""

from kittysploit import *
from lib.protocols.mssql.mssql_client import MSSQLClient


class Module(Post, MSSQLClient):
    __info__ = {
        "name": "MSSQL xp_cmdshell State",
        "description": (
            "Reports xp_cmdshell advanced option value, Ole Automation, and "
            "whether the session can enable them (sysadmin required)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.MSSQL,
        "tags": ["mssql", "xp_cmdshell", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    def run(self):
        sa_row = self.execute_query(
            "SELECT IS_SRVROLEMEMBER('sysadmin') AS is_sa, "
            "SYSTEM_USER AS sysuser, ORIGINAL_LOGIN() AS original"
        ) or []
        row = sa_row[0] if sa_row else {}
        is_sa = bool(row.get("is_sa")) if isinstance(row, dict) else False
        print_info(f"SYSTEM_USER={row.get('sysuser')} sysadmin={is_sa}")

        opts = self.execute_query(
            """
            SELECT name, CAST(value_in_use AS int) AS value_in_use, is_advanced_option
            FROM sys.configurations
            WHERE name IN ('xp_cmdshell', 'Ole Automation Procedures', 'Ad Hoc Distributed Queries')
            ORDER BY name
            """
        ) or []

        print_info("=" * 80)
        print_status("Surface options")
        xp_enabled = False
        for opt in opts:
            name = opt.get("name")
            val = opt.get("value_in_use")
            print_info(f"  {name}: value_in_use={val}")
            if name == "xp_cmdshell" and int(val or 0) == 1:
                xp_enabled = True

        if xp_enabled:
            print_warning("xp_cmdshell is ENABLED — chain post/mssql/manage/xp_cmdshell")
        elif is_sa:
            print_info("xp_cmdshell disabled but sysadmin=1 — can enable via sp_configure")
        else:
            print_info("xp_cmdshell disabled — need sysadmin or impersonate sa")

        print_success("xp_cmdshell state check complete")
        return True