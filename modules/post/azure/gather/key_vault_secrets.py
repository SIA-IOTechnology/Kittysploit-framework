#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json

from kittysploit import *
from lib.post.azure import AzurePostMixin


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Azure Key Vault Secrets",
        "description": (
            "Enumerate Key Vault secrets in the subscription (metadata; optional values "
            "when RBAC allows Key Vault Secrets User/Officer)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "cloud", "keyvault", "secrets"],
        "agent": {
            "risk": "intrusive",
            "effects": ["credential_access", "api_request"],
            "expected_requests": 8,
            "reversible": True,
            "approval_required": True,
            "produces": ["credentials", "risk_signals"],
            "chain": {
                "consumes_capabilities": ["cloud_identity"],
                "suggested_followups": [
                    "post/azure/analyze/rbac_privesc_paths",
                    "listeners/container/kubernetes_api",
                ],
            },
        },
    }

    vault_name = OptString("", "Single vault name (empty = all visible vaults)", False)
    include_values = OptBool(False, "Fetch secret values (requires get permission)", False)
    max_vaults = OptInteger(15, "Maximum vaults to probe", False)
    max_secrets = OptInteger(20, "Maximum secrets per vault", False)
    export_json = OptString("", "Optional JSON export path", False)

    def run(self):
        try:
            vaults = self.list_key_vaults(max_items=int(self.max_vaults or 15))
            filter_name = str(self.vault_name or "").strip().lower()
            if filter_name:
                vaults = [v for v in vaults if str(v.get("name") or "").lower() == filter_name]
            if not vaults:
                print_warning("No Key Vaults found or insufficient ARM read access")
                return self.module_result(success=True, data={"vaults": []})

            all_rows = []
            print_info("=" * 80)
            print_status(f"Probing {len(vaults)} Key Vault(s)")
            for vault in vaults:
                name = vault.get("name")
                uri = vault.get("vault_uri") or ""
                print_info(f"  Vault: {name} ({uri or 'no uri'})")
                if not uri:
                    continue
                secrets = self.list_key_vault_secret_names(
                    str(name),
                    uri,
                    max_items=int(self.max_secrets or 20),
                )
                for secret in secrets:
                    row = {"vault": name, "vault_uri": uri, **secret}
                    if self.include_values and secret.get("id"):
                        value = self.get_key_vault_secret_value(str(secret["id"]))
                        if value:
                            row["value_masked"] = value[:3] + "…" + value[-3:] if len(value) > 8 else "…"
                            row["value_len"] = len(value)
                    all_rows.append(row)
                    print_info(f"    - {secret.get('name')}")

            print_success(f"{len(all_rows)} secret(s) listed")
            if self.export_json:
                relpath = str(self.export_json).lstrip("/")
                if self.write_out_dir(
                    relpath,
                    json.dumps({"secrets": all_rows}, indent=2),
                    quiet=True,
                ):
                    print_success(f"Exported to {self.output_dir_path(relpath)}")

            return self.module_result(success=True, data={"secrets": all_rows})
        except Exception as exc:
            print_error(str(exc))
            return False