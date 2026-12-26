#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.harbor.harbor_session_mixin import HarborSessionMixin


class Module(Post, HarborSessionMixin):
    __info__ = {
        "name": "Harbor Projects",
        "description": "List Harbor projects and flag public exposure",
        "author": "KittySploit Team",
        "session_type": SessionType.HARBOR,
        "tags": ["harbor", "registry", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "post/harbor/gather/repositories",
                    "post/harbor/gather/robot_accounts",
                    "post/cicd/gather/container_registry_creds",
                ],
            },
        },
    }

    max_projects = OptInteger(30, "Maximum projects to list", False)

    def run(self):
        client = self.open_harbor()
        projects = client.list_projects(int(self.max_projects or 30))
        print_info("=" * 80)
        print_status(f"Harbor projects: {len(projects)}")
        public = []
        for proj in projects:
            name = proj.get("name") or ""
            meta = proj.get("metadata") or {}
            is_public = str(meta.get("public") or "").lower() == "true"
            if is_public:
                public.append(name)
            print_info(f"  {name} public={is_public} owner={proj.get('owner_name', '')}")
        if public:
            print_warning(f"Public projects: {', '.join(public)}")
        return self.module_result(success=True, data={"projects": projects, "public": public})