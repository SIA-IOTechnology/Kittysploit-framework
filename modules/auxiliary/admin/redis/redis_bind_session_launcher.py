#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from core.framework.base_module import ModuleResult
from lib.c2.bind_listener_launcher import launch_bind_listener

LISTENER = "listeners/database/redis"


class Module(Auxiliary):
    __info__ = {
        "name": "Redis BIND session launcher",
        "description": "Register a Redis session for post/redis modules",
        "author": "KittySploit Team",
        "tags": ["redis", "database", "bind"],
    }

    host = OptString("127.0.0.1", "Redis host", True)
    port = OptPort(6379, "Port", True)
    password = OptString("", "AUTH password", False)
    db = OptInteger(0, "Database index", False)

    def run(self):
        sid = launch_bind_listener(
            self.framework,
            LISTENER,
            {
                "host": str(self.host or "127.0.0.1"),
                "port": int(self.port or 6379),
                "password": str(self.password or ""),
                "db": int(self.db or 0),
            },
        )
        if not sid:
            print_error("Redis BIND failed")
            return False
        print_success(f"Redis session: {sid}")
        return ModuleResult(success=True, session_id=sid)