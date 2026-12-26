#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.argocd.argocd_session_mixin import ArgoCdSessionMixin


class Module(Post, ArgoCdSessionMixin):
    __info__ = {
        "name": "Argo CD Clusters",
        "description": "Enumerate cluster secrets registered in Argo CD",
        "author": "KittySploit Team",
        "session_type": SessionType.ARGOCD,
        "tags": ["argocd", "kubernetes", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "listeners/container/kubernetes_api",
                    "post/kubernetes/analyze/token_privesc",
                ],
            },
        },
    }

    max_clusters = OptInteger(25, "Maximum clusters", False)

    def run(self):
        client = self.open_argocd()
        clusters = client.list_clusters(int(self.max_clusters or 25))
        print_info("=" * 80)
        print_status(f"Argo CD clusters: {len(clusters)}")
        for cl in clusters:
            meta = cl.get("metadata") or {}
            spec = cl.get("spec") or {}
            print_info(f"  {meta.get('name')} server={(spec.get('server') or '')[:60]}")
        return self.module_result(success=True, data={"clusters": clusters})