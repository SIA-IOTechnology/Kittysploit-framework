#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.harbor.harbor_session_mixin import HarborSessionMixin


class Module(Post, HarborSessionMixin):
    __info__ = {
        "name": "Harbor Robot Accounts",
        "description": "List robot accounts and permission scopes per project",
        "author": "KittySploit Team",
        "session_type": SessionType.HARBOR,
        "tags": ["harbor", "registry", "credentials", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {"suggested_followups": ["post/cicd/gather/scan_pipeline_secrets"]},
        },
    }

    project = OptString("", "Limit to one project name", False)
    max_projects = OptInteger(12, "Projects to scan when project empty", False)

    def run(self):
        client = self.open_harbor()
        projects = (
            [str(self.project)]
            if str(self.project or "").strip()
            else [p.get("name") for p in client.list_projects(int(self.max_projects or 12)) if p.get("name")]
        )
        robots = []
        for pname in projects:
            for bot in client.list_robots(str(pname)):
                robots.append(
                    {
                        "project": pname,
                        "name": bot.get("name"),
                        "expires_at": bot.get("expires_at"),
                        "disabled": bot.get("disable"),
                        "level": bot.get("level"),
                    }
                )
        print_info("=" * 80)
        print_status(f"Robot accounts: {len(robots)}")
        for row in robots[:25]:
            print_info(f"  {row.get('project')}: {row.get('name')} expires={row.get('expires_at')}")
        return self.module_result(success=True, data={"robots": robots})