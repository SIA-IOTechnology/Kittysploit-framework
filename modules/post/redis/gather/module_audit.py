#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List loaded Redis modules and flag high-risk module names."""

from kittysploit import *
from lib.protocols.redis.redis_client import RedisClient


_RISKY = frozenset({"rejson", "redisgraph", "redisai", "vectorset", "timeseries"})


class Module(Post, RedisClient):
    __info__ = {
        "name": "Redis Module Audit",
        "description": "Enumerate MODULE LIST output and highlight modules with elevated attack surface",
        "author": "KittySploit Team",
        "session_type": SessionType.REDIS,
        "tags": ["redis", "modules", "gather", "audit"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {"suggested_followups": ["post/redis/gather/check_redis_hardening", "post/redis/gather/acl_audit"]},
        },
    }

    def run(self):
        try:
            conn = self.get_redis_connection()
        except Exception as exc:
            print_error(str(exc))
            return False

        try:
            raw = conn.execute_command("MODULE", "LIST")
        except Exception as exc:
            print_error(f"MODULE LIST failed: {exc}")
            return False
        modules = []
        if isinstance(raw, list):
            modules = raw
        else:
            text = str(raw or "")
            modules = [line for line in text.splitlines() if line.strip()]

        print_info("=" * 80)
        print_status("Redis module audit")
        risky = []
        for entry in modules[:40]:
            name = ""
            if isinstance(entry, (list, tuple)) and len(entry) >= 2:
                name = str(entry[1])
            else:
                name = str(entry)
            flag = any(r in name.lower() for r in _RISKY)
            if flag:
                risky.append(name)
            print_info(f"  {name}{'  [!]' if flag else ''}")

        if risky:
            print_warning(f"Review modules: {', '.join(risky)}")
        print_success("Module audit complete")
        return self.module_result(success=True, data={"modules": modules, "risky": risky})