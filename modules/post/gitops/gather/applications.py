#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List Argo CD applications from an argocd API session."""

from kittysploit import *
from lib.protocols.argocd.argocd_session_mixin import ArgoCdSessionMixin


class Module(Post, ArgoCdSessionMixin):
    __info__ = {
        "name": "Argo CD Applications",
        "description": "Enumerate Argo CD Application resources visible to the session token",
        "author": "KittySploit Team",
        "session_type": SessionType.ARGOCD,
        "tags": ["argocd", "gitops", "kubernetes", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "post/gitops/gather/repository_surface",
                    "post/gitops/gather/clusters",
                    "listeners/container/kubernetes_api",
                    "post/kubernetes/gather/whoami",
                ],
            },
        },
    }

    max_apps = OptInteger(40, "Maximum applications to list", False)

    def run(self):
        client = self.open_argocd()
        apps = client.list_applications(int(self.max_apps or 40))
        print_info("=" * 80)
        print_status(f"Argo CD applications: {len(apps)}")
        for app in apps[:30]:
            meta = (app.get("metadata") or {})
            spec = (app.get("spec") or {})
            print_info(
                f"  {meta.get('name')} ns={meta.get('namespace')} "
                f"dest={((spec.get('destination') or {}).get('server') or '')[:40]}"
            )
        return self.module_result(success=True, data={"applications": apps})