#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Open listeners/hashicorp/vault_api from inline token/URL."""

from kittysploit import *
from core.framework.base_module import ModuleResult
from lib.c2.bind_listener_launcher import launch_bind_listener

LISTENER = "listeners/hashicorp/vault_api"


class Module(Post):
    __info__ = {
        "name": "Spawn Vault API session",
        "description": "BIND HashiCorp Vault using vault_addr and token options",
        "author": "KittySploit Team",
        "session_type": SessionType.VAULT,
        "tags": ["vault", "bind", "chain"],
    }

    vault_addr = OptString("http://127.0.0.1:8200", "Vault URL", True)
    vault_token = OptString("", "Vault token", True)
    namespace = OptString("", "Enterprise namespace", False)
    verify_ssl = OptBool(True, "Verify TLS", False)

    def run(self):
        sid = launch_bind_listener(
            self.framework,
            LISTENER,
            {
                "vault_addr": str(self.vault_addr or ""),
                "vault_token": str(self.vault_token or ""),
                "namespace": str(self.namespace or ""),
                "verify_ssl": bool(self.verify_ssl),
            },
        )
        if not sid:
            print_error("Vault BIND failed")
            return False
        print_success(f"Vault session: {sid}")
        return ModuleResult(success=True, session_id=sid)