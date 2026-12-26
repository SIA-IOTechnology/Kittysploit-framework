#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List KV v2 secret path metadata (no secret values)."""

from kittysploit import *
from lib.protocols.vault.vault_session_mixin import VaultSessionMixin


class Module(Post, VaultSessionMixin):
    __info__ = {
        "name": "Vault KV Metadata",
        "description": "List keys under a KV v2 mount via metadata API (names only)",
        "author": "KittySploit Team",
        "session_type": SessionType.VAULT,
        "tags": ["vault", "kv", "loot", "metadata"],
        "agent": {
            "risk": "active",
            "approval_required": True,
            "chain": {"suggested_followups": ["post/terraform/loot/state_secrets"]},
        },
    }

    mount = OptString("secret", "KV mount path (e.g. secret or kv)", False)
    prefix = OptString("", "Sub-path under metadata/", False)
    max_keys = OptInteger(50, "Maximum keys to return", False)

    def run(self):
        client = self.open_vault()
        listing = client.list_kv_metadata(
            str(self.mount or "secret"),
            str(self.prefix or ""),
            int(self.max_keys or 50),
        )
        keys = listing.get("keys") or []
        print_info("=" * 80)
        print_status(f"KV metadata keys: {len(keys)}")
        for key in keys[:40]:
            print_info(f"  {key}")
        if not listing.get("ok"):
            print_warning("List failed — check mount type (KV v2) and token policy")
        return self.module_result(success=bool(listing.get("ok")), data=listing)