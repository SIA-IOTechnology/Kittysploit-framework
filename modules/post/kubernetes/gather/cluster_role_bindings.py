#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List ClusterRoleBindings and highlight powerful cluster roles."""

from kittysploit import *
from lib.protocols.kubernetes.kubernetes_session_mixin import KubernetesSessionMixin
import json


HIGH_ROLES = frozenset(
    {
        "cluster-admin",
        "admin",
        "edit",
        "system:node",
        "system:masters",
    }
)


class Module(Post, KubernetesSessionMixin):
    __info__ = {
        "name": "Kubernetes ClusterRoleBindings",
        "description": "Enumerate ClusterRoleBindings and flag high-privilege role refs",
        "author": "KittySploit Team",
        "session_type": SessionType.KUBERNETES,
        "tags": ["kubernetes", "rbac", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {"suggested_followups": ["post/kubernetes/analyze/rbac_privesc"]},
        },
    }

    highlight_only = OptBool(False, "Only show bindings to sensitive cluster roles", False)
    export_json = OptString("", "Optional loot JSON", False)

    def run(self):
        client = self.open_kubernetes()
        result = client.get("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
        if not result.ok:
            print_error(result.error or f"HTTP {result.status_code}")
            return False
        items = (result.body or {}).get("items") or []

        print_info("=" * 80)
        print_status(f"ClusterRoleBindings ({len(items)})")
        flagged = []
        for crb in items:
            meta = crb.get("metadata") or {}
            name = meta.get("name", "?")
            role_ref = crb.get("roleRef") or {}
            role_name = role_ref.get("name", "")
            subjects = crb.get("subjects") or []
            sensitive = role_name in HIGH_ROLES or "admin" in role_name.lower()
            if self.highlight_only and not sensitive:
                continue
            line = f"  - {name} -> {role_ref.get('kind')}/{role_name} subjects={len(subjects)}"
            if sensitive:
                print_warning(line)
                flagged.append(crb)
            else:
                print_info(line)
            for sub in subjects[:5]:
                print_info(
                    f"      {sub.get('kind')}/{sub.get('name')} ns={sub.get('namespace', '*')}"
                )

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            payload = flagged if self.highlight_only else items
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(payload, indent=2), quiet=True)
                print_success(f"Exported -> {self.output_dir_path(relpath)}")

        print_success(f"Done ({len(flagged)} high-impact binding(s) highlighted)")
        return True