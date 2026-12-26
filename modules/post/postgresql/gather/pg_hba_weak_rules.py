#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Review pg_hba.conf for trust/weak authentication rules on a PostgreSQL session."""

from __future__ import annotations

import re
from typing import List, Tuple

from kittysploit import *
from lib.protocols.postgresql.postgresql_client import PostgreSQLClient

_WEAK_METHODS = frozenset({"trust", "password", "md5"})


class Module(Post, PostgreSQLClient):
    __info__ = {
        "name": "PostgreSQL pg_hba Weak Rules",
        "description": "Show pg_hba_file_rules and flag trust/password/md5 for broad CIDRs",
        "author": "KittySploit Team",
        "session_type": SessionType.POSTGRESQL,
        "tags": ["postgresql", "hardening", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {"suggested_followups": ["post/postgresql/gather/check_postgresql_hardening"]},
        },
    }

    def run(self):
        try:
            rows = self.execute_query(
                "SELECT type, database, user_name, address, netmask, auth_method "
                "FROM pg_hba_file_rules ORDER BY rule_number"
            )
        except Exception as exc:
            print_error(f"pg_hba_file_rules unavailable: {exc}")
            return self.module_result(success=False, error=str(exc))

        print_info("=" * 80)
        print_status("pg_hba rules")
        weak: List[Tuple[str, str, str]] = []
        for row in rows or []:
            if isinstance(row, dict):
                method = str(row.get("auth_method", "")).lower()
                addr = str(row.get("address", ""))
                db = str(row.get("database", ""))
                user = str(row.get("user_name", ""))
            else:
                method = str(row[5] if len(row) > 5 else "").lower()
                addr = str(row[3] if len(row) > 3 else "")
                db = str(row[1] if len(row) > 1 else "")
                user = str(row[2] if len(row) > 2 else "")
            print_info(f"  {db} {user} {addr} -> {method}")
            if method in _WEAK_METHODS and (addr in ("all", "0.0.0.0", "::", "samehost") or addr.startswith("0.0.0.0")):
                weak.append((db, user, method))

        if weak:
            print_warning(f"{len(weak)} weak rule(s) matched")
        print_success("pg_hba review complete")
        return self.module_result(success=True, data={"weak": weak})