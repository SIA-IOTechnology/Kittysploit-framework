#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Open a PostgreSQL BIND session (listeners/database/postgresql)."""

from kittysploit import *
from core.framework.base_module import ModuleResult
from lib.c2.bind_listener_launcher import launch_bind_listener

LISTENER = "listeners/database/postgresql"


class Module(Auxiliary):
    __info__ = {
        "name": "PostgreSQL BIND session launcher",
        "description": "Register a PostgreSQL session for post/postgresql modules",
        "author": "KittySploit Team",
        "tags": ["postgresql", "database", "bind"],
    }

    host = OptString("127.0.0.1", "PostgreSQL host", True)
    port = OptPort(5432, "Port", True)
    username = OptString("postgres", "Username", True)
    password = OptString("", "Password", False)
    database = OptString("postgres", "Database", False)

    def run(self):
        sid = launch_bind_listener(
            self.framework,
            LISTENER,
            {
                "host": str(self.host or "127.0.0.1"),
                "port": int(self.port or 5432),
                "username": str(self.username or "postgres"),
                "password": str(self.password or ""),
                "database": str(self.database or "postgres"),
            },
        )
        if not sid:
            print_error("PostgreSQL BIND failed")
            return False
        print_success(f"PostgreSQL session: {sid}")
        return ModuleResult(success=True, session_id=sid)