#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.harbor.client import HarborApiClient


class Module(Listener):
    __info__ = {
        "name": "Harbor Registry API",
        "description": "BIND to Harbor v2 API with robot/account credentials",
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.HARBOR,
        "protocol": "https",
        "agent": {
            "chain": {
                "suggested_followups": [
                    "post/harbor/gather/projects",
                    "post/harbor/gather/repositories",
                    "post/harbor/gather/robot_accounts",
                ],
            },
        },
    }

    base_url = OptString("", "Harbor URL (https://registry.example)", True)
    username = OptString("admin", "Harbor username or robot account", True)
    password = OptString("", "Password or robot secret", True)
    verify_ssl = OptBool(True, "Verify TLS", False)

    def run(self):
        base = str(self.base_url or "").strip().rstrip("/")
        user = str(self.username or "")
        pwd = str(self.password or "")
        if not base or not user or not pwd:
            print_error("base_url, username, and password required")
            return False

        client = HarborApiClient(base, user, pwd, verify_ssl=bool(self.verify_ssl))
        probe = client.ping()
        if not probe.get("ok"):
            print_error(f"Harbor probe failed: {probe}")
            return False

        projects = client.list_projects(10)
        print_success(f"Harbor API OK — projects visible: {len(projects)}")

        host = base.replace("https://", "").replace("http://", "").split("/")[0]
        port = 443 if base.startswith("https") else 80
        extra = {
            "base_url": base,
            "username": user,
            "password": pwd,
            "verify_ssl": bool(self.verify_ssl),
        }
        return (client, host, int(port), extra)