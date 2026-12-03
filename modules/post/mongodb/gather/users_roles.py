#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Enumerate MongoDB users, roles, and authentication mechanisms."""

from kittysploit import *
from lib.protocols.mongodb.mongodb_client import MongoDBClient


class Module(Post, MongoDBClient):
    __info__ = {
        "name": "MongoDB Users and Roles",
        "description": "List database users and role assignments via usersInfo",
        "author": "KittySploit Team",
        "session_type": SessionType.MONGODB,
        "tags": ["mongodb", "gather", "credentials", "post"],
        "agent": {"risk": "intrusive", "approval_required": True, "produces": ["credentials"]},
    }

    database = OptString("", "Limit usersInfo to one database (empty = all)", False)

    def run(self):
        conn = self.get_mongodb_connection()
        db_filter = str(self.database or "").strip()
        users = []
        try:
            targets = [db_filter] if db_filter else self.list_databases()
            for db_name in targets:
                try:
                    result = conn[db_name].command("usersInfo")
                    users.extend(result.get("users") or [])
                except Exception:
                    continue
            if not users and not db_filter:
                result = conn.admin.command("usersInfo")
                users = result.get("users") or []
        except Exception as exc:
            raise ProcedureError(FailureType.Unknown, f"usersInfo failed: {exc}")

        print_info("=" * 80)
        print_status(f"MongoDB users ({len(users)})")
        for user in users:
            name = user.get("user", "?")
            db = user.get("db", "?")
            roles = user.get("roles") or []
            mechs = user.get("mechanisms") or user.get("authenticationRestrictions")
            print_info(f"\n  {db}.{name}")
            if roles:
                for role in roles[:20]:
                    if isinstance(role, dict):
                        print_info(f"    role: {role.get('role')} @ {role.get('db', db)}")
                    else:
                        print_info(f"    role: {role}")
            if mechs:
                print_info(f"    auth: {mechs}")

        print_info("=" * 80)
        print_success("MongoDB user enumeration completed")
        return True