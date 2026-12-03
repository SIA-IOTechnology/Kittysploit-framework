#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""MongoDB serverStatus snapshot for post-exploitation triage."""

from kittysploit import *
from lib.protocols.mongodb.mongodb_client import MongoDBClient
import json


class Module(Post, MongoDBClient):
    __info__ = {
        "name": "MongoDB Server Status",
        "description": "Run serverStatus and highlight version, storage, replSet, and security knobs",
        "author": "KittySploit Team",
        "session_type": SessionType.MONGODB,
        "tags": ["mongodb", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints"]},
    }

    export_json = OptString("", "Optional loot JSON path", False)

    def run(self):
        conn = self.get_mongodb_connection()
        try:
            status = conn.admin.command("serverStatus")
        except Exception as exc:
            raise ProcedureError(FailureType.Unknown, f"serverStatus failed: {exc}")

        version = status.get("version", "")
        host = (status.get("host") or status.get("process") or "")
        storage = (status.get("storageEngine") or {}).get("name", "")
        repl = status.get("repl") or {}
        security = status.get("security") or {}

        print_info("=" * 80)
        print_status("MongoDB serverStatus")
        print_info(f"  version: {version}")
        print_info(f"  host: {host}")
        print_info(f"  storageEngine: {storage}")
        if repl:
            print_info(f"  replSet: {repl.get('setName', 'n/a')} primary: {repl.get('ismaster')}")
        if security:
            print_info(f"  security: {json.dumps(security, default=str)[:200]}")

        connections = status.get("connections") or {}
        if connections:
            print_info(
                f"  connections: current={connections.get('current')} "
                f"available={connections.get('available')}"
            )

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(status, indent=2, default=str), quiet=True)
                print_success(f"Full status -> {self.output_dir_path(relpath)}")

        print_success("serverStatus complete")
        return True