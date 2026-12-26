#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.vault.vault_session_mixin import VaultSessionMixin


class Module(Post, VaultSessionMixin):
    __info__ = {
        "name": "Vault Secret Engines",
        "description": "List mounted secret engines and types (sys/mounts)",
        "author": "KittySploit Team",
        "session_type": SessionType.VAULT,
        "tags": ["vault", "hashicorp", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {"suggested_followups": ["post/hashicorp/loot/kv_metadata", "post/hashicorp/gather/policy_audit"]},
        },
    }

    def run(self):
        client = self.open_vault()
        mounts = client.list_secret_engines()
        data = mounts.get("mounts") or {}
        print_info("=" * 80)
        print_status(f"Secret engine mounts: {len(data)}")
        rows = []
        for path, meta in data.items():
            if not isinstance(meta, dict):
                continue
            rows.append((path, meta.get("type"), meta.get("description", "")[:40]))
            print_info(f"  {path} type={meta.get('type')}")
        if rows:
            print_table(["Mount", "Type", "Description"], rows[:30])
        return self.module_result(success=mounts.get("ok", False), data={"mounts": data})