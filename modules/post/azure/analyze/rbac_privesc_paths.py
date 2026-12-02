#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json

from kittysploit import *
from lib.post.azure import AzurePostMixin


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Azure RBAC PrivEsc Paths",
        "description": (
            "Correlate RBAC role assignments with practical Azure privilege escalation paths "
            "(Owner, User Access Administrator, Contributor, Key Vault Officer)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "cloud", "privesc", "rbac"],
        "agent": {
            "risk": "passive",
            "effects": ["api_request"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "privesc_paths"],
            "chain": {
                "consumes_capabilities": ["cloud_identity"],
                "produces_capabilities": ["cloud_admin"],
                "suggested_followups": [
                    "post/azure/gather/enum_resources",
                    "post/azure/gather/role_assignments",
                    "post/azure/gather/key_vault_secrets",
                    "post/azure/gather/storage_account_keys",
                    "post/azure/analyze/aks_attack_surface",
                ],
            },
        },
    }

    include_custom_roles = OptBool(
        True,
        "Resolve assigned role definitions (custom roles, roleAssignments/write)",
        False,
    )
    export_json = OptString("", "Optional JSON export path", False)

    def run(self):
        try:
            identity = self._azure_whoami()
            oid = str(identity.get("object_id") or "")
            assignments = self._azure_list_role_assignments(max_items=200)
            paths = self._azure_role_privesc_hints(
                assignments,
                principal_id=oid,
                include_custom_roles=bool(self.include_custom_roles),
            )

            print_info("=" * 80)
            print_status(f"Principal: {identity.get('upn') or oid}")
            if not paths:
                print_warning("No high-impact roles or dangerous actions mapped to this principal")
                return self.module_result(success=True, data={"paths": []})

            for path in paths:
                print_warning(f"[{path['severity']}] {path['id']} — {path['impact']}")

            print_success(f"{len(paths)} privesc path(s)")
            if self.export_json:
                payload = {"identity": identity, "paths": paths, "assignments": assignments[:50]}
                relpath = str(self.export_json).lstrip("/")
                if self.write_out_dir(relpath, json.dumps(payload, indent=2), quiet=True):
                    print_success(f"Exported to {self.output_dir_path(relpath)}")

            return self.module_result(success=True, data={"paths": paths})
        except Exception as exc:
            print_error(str(exc))
            return False