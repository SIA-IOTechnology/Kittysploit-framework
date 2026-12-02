#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""List GitLab runner registration tokens / metadata (API-visible fields)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.cicd.cicd_session_mixin import CicdSessionMixin
from lib.protocols.cicd.client import GitlabApiClient


class Module(Post, CicdSessionMixin):
    __info__ = {
        "name": "GitLab Runner Enumeration",
        "description": (
            "Enumerate project and group runners via GitLab API (token fields when exposed)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.CICD,
        "tags": ["gitlab", "cicd", "runners"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "chain": {
                "suggested_followups": ["post/cicd/manage/pipeline_trigger"],
            },
        },
    }

    max_projects = OptInteger(20, "GitLab projects to inspect", False)

    def check(self):
        return self.cicd_platform == "gitlab" and self.open_cicd().ping().get("ok")

    def run(self):
        if self.cicd_platform != "gitlab":
            print_error("GitLab cicd session required")
            return False
        client = self.open_cicd()
        api = client if isinstance(client, GitlabApiClient) else client
        list_projects = getattr(api, "list_projects", None)
        if not list_projects:
            print_error("Client missing list_projects")
            return False

        rows = []
        for project in list_projects(int(self.max_projects or 20)):
            pid = project.get("id")
            name = project.get("path_with_namespace") or project.get("name")
            if not pid:
                continue
            runners = api.list_project_runners(int(pid))
            gid = project.get("namespace", {}).get("id") if isinstance(project.get("namespace"), dict) else None
            group_runners = []
            if gid:
                group_runners = api.list_group_runners(int(gid))
            if runners or group_runners:
                rows.append(
                    {
                        "project": name,
                        "project_id": pid,
                        "runners": runners,
                        "group_runners": group_runners,
                    }
                )
                print_info(f"  {name}: {len(runners)} project runner(s), {len(group_runners)} group")

        if not rows:
            print_warning("No runners visible with current token scopes")
        else:
            print_success(f"Runner metadata for {len(rows)} project(s)")
        return self.module_result(success=True, data={"runner_inventory": rows})