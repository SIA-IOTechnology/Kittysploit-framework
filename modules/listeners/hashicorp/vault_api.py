#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""BIND listener for HashiCorp Vault HTTP API (token or namespace)."""

from kittysploit import *
from lib.protocols.vault.client import VaultApiClient


class Module(Listener):
    __info__ = {
        "name": "HashiCorp Vault API",
        "description": (
            "Authenticate to Vault with X-Vault-Token and register a vault session "
            "for post/hashicorp modules."
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.VAULT,
        "protocol": "http",
        "agent": {
            "chain": {
                "suggested_followups": [
                    "post/hashicorp/gather/policy_audit",
                    "post/hashicorp/gather/secret_engines",
                    "post/hashicorp/loot/kv_metadata",
                ],
            },
        },
    }

    vault_addr = OptString("http://127.0.0.1:8200", "Vault base URL", True)
    vault_token = OptString("", "Vault token", True)
    namespace = OptString("", "Vault enterprise namespace (optional)", False)
    verify_ssl = OptBool(True, "Verify TLS", False)

    def run(self):
        base = str(self.vault_addr or "").strip().rstrip("/")
        token = str(self.vault_token or "").strip()
        if not base or not token:
            print_error("vault_addr and vault_token are required")
            return False

        client = VaultApiClient(
            base,
            token,
            namespace=str(self.namespace or ""),
            verify_ssl=bool(self.verify_ssl),
        )
        print_status(f"Probing Vault at {base}")
        health = client.ping()
        if not health.get("ok"):
            print_error(f"Vault health check failed: HTTP {health.get('status')}")
            return False

        meta = client.token_lookup_self()
        policies = []
        if meta.get("ok"):
            data = meta.get("data") or {}
            policies = data.get("policies") or []
            print_success(f"Vault token valid — policies: {', '.join(policies[:8]) or 'none'}")
        else:
            print_warning("lookup-self failed; continuing with list-only probes")

        host = base.replace("https://", "").replace("http://", "").split("/")[0]
        port = 443 if base.startswith("https") else 8200
        if ":" in host:
            host, _, port_str = host.partition(":")
            try:
                port = int(port_str)
            except ValueError:
                pass

        additional_data = {
            "base_url": base,
            "vault_addr": base,
            "token": token,
            "vault_token": token,
            "namespace": str(self.namespace or ""),
            "verify_ssl": bool(self.verify_ssl),
            "policies": policies,
            "vault_client": client,
        }
        return (client, host, int(port), additional_data)