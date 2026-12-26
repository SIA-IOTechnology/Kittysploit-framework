#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Extract Git repository URLs from Argo CD Applications."""

from kittysploit import *
from lib.protocols.argocd.argocd_session_mixin import ArgoCdSessionMixin


class Module(Post, ArgoCdSessionMixin):
    __info__ = {
        "name": "Argo CD Repository Surface",
        "description": "Collect unique Git/Helm repo URLs from Application specs",
        "author": "KittySploit Team",
        "session_type": SessionType.ARGOCD,
        "tags": ["argocd", "gitops", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "post/cicd/gather/terraform_backend_state",
                    "post/cicd/gather/scan_pipeline_secrets",
                    "listeners/multi/cicd_api",
                ],
            },
        },
    }

    max_apps = OptInteger(50, "Applications to parse", False)

    def run(self):
        client = self.open_argocd()
        apps = client.list_applications(int(self.max_apps or 50))
        repos = set()
        for app in apps:
            spec = app.get("spec") or {}
            src = spec.get("source") or {}
            if src.get("repoURL"):
                repos.add(str(src["repoURL"]))
            for s in spec.get("sources") or []:
                if isinstance(s, dict) and s.get("repoURL"):
                    repos.add(str(s["repoURL"]))
        ordered = sorted(repos)
        print_info("=" * 80)
        print_status(f"Unique repository URLs: {len(ordered)}")
        for url in ordered[:30]:
            print_info(f"  {url}")
        return self.module_result(success=True, data={"repositories": ordered})