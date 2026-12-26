#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate HashiCorp Vault ACL policies and auth methods (vault session or options)."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from kittysploit import *
from lib.protocols.vault.vault_session_mixin import VaultSessionMixin


class Module(Post, VaultSessionMixin):
    __info__ = {
        "name": "HashiCorp Vault Policy Audit",
        "description": (
            "List ACL policy names, optional policy rules preview, and configured auth "
            "methods via the Vault HTTP API (vault session or vault_addr/token options)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.VAULT,
        "tags": ["hashicorp", "vault", "secrets", "post", "audit"],
        "agent": {
            "risk": "active",
            "approval_required": True,
            "chain": {
                "suggested_followups": [
                    "post/hashicorp/gather/secret_engines",
                    "post/hashicorp/loot/kv_metadata",
                    "post/terraform/loot/state_secrets",
                    "post/cicd/gather/terraform_backend_state",
                ],
            },
        },
    }

    vault_addr = OptString("", "Override Vault URL when not using a vault session", False)
    vault_token = OptString("", "Override token when not using a vault session", False)
    fetch_policy_rules = OptBool(False, "Fetch HCL/JSON rules for each policy (noisy)", False)
    max_policies = OptInteger(30, "Maximum policies to preview", False)
    export_json = OptString("", "Optional JSON export", False)

    def run(self):
        from lib.protocols.vault.client import VaultApiClient

        client = None
        if str(self.vault_addr or "").strip() and str(self.vault_token or "").strip():
            client = VaultApiClient(
                str(self.vault_addr).strip(),
                str(self.vault_token).strip(),
            )
        else:
            try:
                client = self.open_vault()
            except Exception as exc:
                print_error(str(exc))
                return self.module_result(success=False, error=str(exc))

        print_info("=" * 80)
        print_status("HashiCorp Vault policy audit")

        policies = client.list_acl_policies()
        auth = client.request("GET", "sys/auth")
        seal = client.request("GET", "sys/seal-status")

        policy_names: List[str] = []
        if policies.get("ok"):
            policy_names = (policies.get("keys") or [])[: int(self.max_policies or 30)]

        print_success(f"Policies visible: {len(policy_names)}")
        for name in policy_names[:20]:
            print_info(f"  - {name}")

        if auth.status_code == 200:
            try:
                methods = (auth.json().get("data") or {})
            except json.JSONDecodeError:
                methods = {}
            print_status(f"Auth methods: {len(methods)}")
            for mount, meta in list(methods.items())[:15]:
                if isinstance(meta, dict):
                    print_info(f"  {mount} type={meta.get('type')}")

        rules_preview: Dict[str, Any] = {}
        if self.fetch_policy_rules:
            for name in policy_names[:10]:
                detail = client.request("GET", f"sys/policies/acl/{name}")
                if detail.status_code == 200:
                    try:
                        rules_preview[name] = (detail.json().get("data") or {})
                    except json.JSONDecodeError:
                        pass

        payload = {
            "policies": policy_names,
            "rules_preview": rules_preview,
            "seal": seal.json() if seal.status_code == 200 else {},
        }
        if self.export_json:
            path = str(self.export_json).lstrip("/")
            if self.write_out_dir(path, json.dumps(payload, indent=2), quiet=True):
                print_success(f"Exported to {self.output_dir_path(path)}")

        return self.module_result(success=bool(policy_names) or auth.status_code == 200, data=payload)