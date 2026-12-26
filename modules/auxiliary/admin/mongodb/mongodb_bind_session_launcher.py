#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from core.framework.base_module import ModuleResult
from lib.c2.bind_listener_launcher import launch_bind_listener

LISTENER = "listeners/database/mongodb"


class Module(Auxiliary):
    __info__ = {
        "name": "MongoDB BIND session launcher",
        "description": "Register a MongoDB session for post/mongodb modules",
        "author": "KittySploit Team",
        "tags": ["mongodb", "database", "bind"],
    }

    host = OptString("127.0.0.1", "MongoDB host", True)
    port = OptPort(27017, "Port", True)
    username = OptString("", "Username (optional)", False)
    password = OptString("", "Password (optional)", False)
    database = OptString("admin", "Auth database", False)

    def run(self):
        sid = launch_bind_listener(
            self.framework,
            LISTENER,
            {
                "host": str(self.host or "127.0.0.1"),
                "port": int(self.port or 27017),
                "username": str(self.username or ""),
                "password": str(self.password or ""),
                "database": str(self.database or "admin"),
            },
        )
        if not sid:
            print_error("MongoDB BIND failed")
            return False
        print_success(f"MongoDB session: {sid}")
        return ModuleResult(success=True, session_id=sid)