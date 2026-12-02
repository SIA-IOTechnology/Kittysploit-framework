#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json

from kittysploit import *
from lib.post.azure import AzurePostMixin


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Azure Role Assignments",
        "description": "List subscription RBAC role assignments visible to the Run Command session identity",
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "cloud", "rbac", "enumeration"],
        "agent": {
            "risk": "passive",
            "effects": ["api_request"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {
                "consumes_capabilities": ["cloud_identity"],
                "suggested_followups": [
                    "post/azure/analyze/rbac_privesc_paths",
                    "post/azure/gather/key_vault_secrets",
                    "post/azure/gather/storage_account_keys",
                ],
            },
        },
    }

    max_items = OptInteger(150, "Maximum role assignments to fetch", False)
    export_json = OptString("", "Optional JSON export path", False)

    def run(self):
        try:
            identity = self._azure_whoami()
            print_info("=" * 80)
            print_status(f"Azure identity: {identity.get('upn') or identity.get('object_id')}")
            rows = self._azure_list_role_assignments(max_items=int(self.max_items or 150))
            if not rows:
                print_warning("No role assignments returned")
                return self.module_result(success=True, data={"assignments": []})

            oid = str(identity.get("object_id") or "").lower()
            for row in rows[:40]:
                marker = " *" if oid and str(row.get("principal_id") or "").lower() == oid else ""
                print_info(
                    f"  {row.get('principal_type')} {row.get('principal_id')}{marker} "
                    f"-> {row.get('role_definition_id', '').split('/')[-1]}"
                )
            if len(rows) > 40:
                print_info(f"  ... and {len(rows) - 40} more")

            print_success(f"{len(rows)} assignment(s)")
            if self.export_json:
                relpath = str(self.export_json).lstrip("/")
                if self.write_out_dir(
                    relpath,
                    json.dumps({"identity": identity, "assignments": rows}, indent=2),
                    quiet=True,
                ):
                    print_success(f"Exported to {self.output_dir_path(relpath)}")

            return self.module_result(success=True, data={"assignments": rows, "identity": identity})
        except Exception as exc:
            print_error(str(exc))
            return False