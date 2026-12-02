#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Open an LDAP BIND framework session with supplied or workflow credentials."""

from __future__ import annotations

from kittysploit import *
from core.framework.base_module import ModuleResult
from lib.c2.bind_listener_launcher import launch_bind_listener

LDAP_LISTENER = "listeners/database/ldap"


class Module(Auxiliary):
    __info__ = {
        "name": "LDAP BIND session launcher",
        "description": "Register an interactive LDAP session for post/ldap modules and workflows.",
        "author": "KittySploit Team",
        "tags": ["ldap", "ad", "bind", "workflow"],
        "agent": {
            "risk": "intrusive",
            "produces": ["authenticated_session", "ldap_access"],
            "chain": {
                "suggested_followups": [
                    "post/ldap/gather/adcs_templates",
                    "post/ldap/gather/kerberoast",
                    "post/ldap/gather/delegation_audit",
                ],
            },
        },
    }

    target = OptString("", "Domain controller host/IP", True)
    port = OptPort(389, "LDAP port", False)
    username = OptString("", "Bind user (DOMAIN\\\\user or user@domain)", True)
    password = OptString("", "Bind password", True)
    use_ssl = OptBool(False, "Use LDAPS", False)
    base_dn = OptString("", "Optional base DN", False)

    def __init__(self, framework=None):
        super().__init__(framework)
        self.ldap_session_id = ""

    def run(self):
        host = str(self.target or "").strip()
        if not host:
            print_error("target required")
            return False

        session_id = launch_bind_listener(
            self.framework,
            LDAP_LISTENER,
            {
                "host": host,
                "port": int(self.port or 389),
                "username": str(self.username or ""),
                "password": str(self.password or ""),
                "use_ssl": bool(self.use_ssl),
                "base_dn": str(self.base_dn or ""),
            },
        )
        if not session_id:
            print_error("LDAP BIND session failed")
            return False

        self.ldap_session_id = session_id
        print_success(f"LDAP session: {session_id}")
        return ModuleResult(success=True, session_id=session_id)