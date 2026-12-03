#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate SQL Server Agent jobs (msdb) when accessible."""

from kittysploit import *
from lib.protocols.mssql.mssql_client import MSSQLClient


class Module(Post, MSSQLClient):
    __info__ = {
        "name": "MSSQL SQL Agent Jobs",
        "description": "List SQL Agent jobs, schedules, and last run status from msdb",
        "author": "KittySploit Team",
        "session_type": SessionType.MSSQL,
        "tags": ["mssql", "agent", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    include_steps = OptBool(False, "List job steps (command text truncated)", False)

    def run(self):
        jobs = self.execute_query(
            """
            SELECT j.job_id, j.name, j.enabled, j.description,
                   h.run_date, h.run_time, h.run_status, h.message
            FROM msdb.dbo.sysjobs j
            LEFT JOIN msdb.dbo.sysjobhistory h
              ON j.job_id = h.job_id AND h.step_id = 0
            ORDER BY j.name
            """
        ) or []

        print_info("=" * 80)
        print_status(f"SQL Agent jobs ({len(jobs)})")
        for row in jobs[:60]:
            print_info(
                f"  - {row.get('name')} enabled={row.get('enabled')} "
                f"last_status={row.get('run_status')} date={row.get('run_date')}"
            )
            if row.get("message"):
                msg = str(row.get("message"))[:120]
                print_info(f"      {msg}")

        if self.include_steps:
            steps = self.execute_query(
                """
                SELECT j.name AS job_name, s.step_id, s.step_name, s.subsystem,
                       LEFT(s.command, 200) AS command_preview
                FROM msdb.dbo.sysjobs j
                INNER JOIN msdb.dbo.sysjobsteps s ON j.job_id = s.job_id
                ORDER BY j.name, s.step_id
                """
            ) or []
            print_info("-" * 80)
            print_status(f"Job steps ({len(steps)})")
            for row in steps[:40]:
                print_info(
                    f"  {row.get('job_name')} step {row.get('step_id')}: "
                    f"{row.get('step_name')} ({row.get('subsystem')})"
                )
                if row.get("command_preview"):
                    print_info(f"      {row.get('command_preview')}")

        print_success("SQL Agent job enumeration complete")
        return True