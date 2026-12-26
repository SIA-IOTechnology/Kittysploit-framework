#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.harbor.harbor_session_mixin import HarborSessionMixin


class Module(Post, HarborSessionMixin):
    __info__ = {
        "name": "Harbor Repositories",
        "description": "Enumerate repositories per Harbor project",
        "author": "KittySploit Team",
        "session_type": SessionType.HARBOR,
        "tags": ["harbor", "registry", "gather"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    project = OptString("", "Single project (empty = all visible projects)", False)
    max_repos = OptInteger(20, "Repositories per project", False)
    max_projects = OptInteger(10, "Projects to scan when project empty", False)

    def run(self):
        client = self.open_harbor()
        names = [str(self.project or "").strip()] if str(self.project or "").strip() else []
        if not names:
            names = [p.get("name") for p in client.list_projects(int(self.max_projects or 10)) if p.get("name")]

        rows = []
        for pname in names:
            repos = client.list_repositories(pname, int(self.max_repos or 20))
            for repo in repos:
                rows.append(
                    {
                        "project": pname,
                        "name": repo.get("name"),
                        "artifact_count": repo.get("artifact_count"),
                    }
                )
            print_info(f"  {pname}: {len(repos)} repo(s)")

        print_info("=" * 80)
        print_success(f"Repositories indexed: {len(rows)}")
        if rows:
            print_table(
                ["Project", "Repository", "Artifacts"],
                [(r["project"], (r.get("name") or "")[-50:], str(r.get("artifact_count") or "")) for r in rows[:40]],
            )
        return self.module_result(success=True, data={"repositories": rows})