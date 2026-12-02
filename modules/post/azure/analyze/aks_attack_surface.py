#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json

from kittysploit import *
from lib.post.azure import AzurePostMixin


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Azure AKS Attack Surface",
        "description": (
            "Enumerate AKS clusters (API FQDN, RBAC, local accounts, identity profile) "
            "and suggest Kubernetes post-exploitation follow-ups."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "cloud", "aks", "kubernetes", "privesc"],
        "agent": {
            "risk": "passive",
            "effects": ["api_request"],
            "expected_requests": 6,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "kube_api"],
            "chain": {
                "consumes_capabilities": ["cloud_identity"],
                "produces_capabilities": ["kubernetes_api"],
                "suggested_followups": [
                    "listeners/container/kubernetes_api",
                    "post/kubernetes/gather/whoami",
                    "post/kubernetes/analyze/rbac_privesc",
                    "post/kubernetes/gather/secrets",
                ],
            },
        },
    }

    max_clusters = OptInteger(15, "Maximum AKS clusters to inspect", False)
    export_json = OptString("", "Optional JSON export path", False)

    def _risk_notes(self, props: dict) -> List[str]:
        notes: List[str] = []
        if props.get("enableRBAC") is False:
            notes.append("Kubernetes RBAC disabled — ABAC/legacy mode risk")
        if props.get("disableLocalAccounts") is False:
            notes.append("Local Kubernetes accounts may still be enabled")
        access = props.get("apiServerAccessProfile") or {}
        if not (access.get("authorizedIPRanges") or []):
            notes.append("No API server authorized IP ranges configured (public API exposure)")
        if props.get("privateFQDN") and not props.get("fqdn"):
            notes.append("Private cluster — pivot via peered/VNet or run command on jump host")
        aad = props.get("aadProfile") or {}
        if aad.get("managed") and aad.get("enableAzureRBAC"):
            notes.append("Azure RBAC for Kubernetes enabled — correlate with Entra role assignments")
        return notes

    def run(self):
        try:
            clusters = self.list_aks_clusters(max_items=int(self.max_clusters or 15))
            if not clusters:
                print_warning("No AKS clusters found in subscription")
                return self.module_result(success=True, data={"clusters": []})

            findings = []
            print_info("=" * 80)
            print_status(f"AKS clusters: {len(clusters)}")
            for cluster in clusters:
                name = cluster.get("name")
                props = cluster.get("properties") or {}
                fqdn = props.get("fqdn") or props.get("privateFQDN") or ""
                notes = self._risk_notes(props)
                api_url = f"https://{fqdn}:443" if fqdn and not fqdn.startswith("http") else fqdn
                row = {
                    "name": name,
                    "resource_group": cluster.get("resource_group"),
                    "id": cluster.get("id"),
                    "api_server": api_url,
                    "kubernetes_version": props.get("kubernetesVersion"),
                    "notes": notes,
                }
                findings.append(row)
                print_info(f"  {name} — {api_url or 'no public fqdn'}")
                for note in notes:
                    print_warning(f"    {note}")
                if api_url:
                    print_info(
                        f"    Next: use listeners/container/kubernetes_api "
                        f"set api_server {api_url} (+ token from listClusterAdminCredential if permitted)"
                    )

            if self.export_json:
                relpath = str(self.export_json).lstrip("/")
                if self.write_out_dir(relpath, json.dumps({"clusters": findings}, indent=2), quiet=True):
                    print_success(f"Exported to {self.output_dir_path(relpath)}")

            return self.module_result(success=True, data={"clusters": findings})
        except Exception as exc:
            print_error(str(exc))
            return False