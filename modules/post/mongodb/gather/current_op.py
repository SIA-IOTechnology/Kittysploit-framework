#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""MongoDB currentOp snapshot for hot queries and long-running ops."""

from kittysploit import *
from lib.protocols.mongodb.mongodb_client import MongoDBClient
import json


class Module(Post, MongoDBClient):
    __info__ = {
        "name": "MongoDB Current Operations",
        "description": "Run currentOp and list active/long-running operations",
        "author": "KittySploit Team",
        "session_type": SessionType.MONGODB,
        "tags": ["mongodb", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints"]},
    }

    min_secs = OptInteger(1, "Highlight ops running at least N seconds", False)
    max_rows = OptInteger(25, "Max operations to print", False)
    export_json = OptString("", "Optional loot JSON path", False)

    def run(self):
        conn = self.get_mongodb_connection()
        try:
            result = conn.admin.command({"currentOp": 1, "$all": True})
        except Exception as exc:
            raise ProcedureError(FailureType.Unknown, f"currentOp failed: {exc}")

        inprog = result.get("inprog") or []
        threshold = max(0, int(self.min_secs or 0))
        max_rows = max(1, int(self.max_rows or 25))

        print_info("=" * 80)
        print_status(f"MongoDB currentOp — {len(inprog)} in progress")

        shown = 0
        for op in inprog:
            secs = op.get("secs_running") or op.get("microsecs_running", 0)
            if isinstance(secs, int) and secs > 1_000_000:
                secs = secs / 1_000_000.0
            if threshold and (secs or 0) < threshold:
                continue
            shown += 1
            if shown > max_rows:
                break
            client = op.get("client") or op.get("clientMetadata", {}).get("application", {})
            ns = op.get("ns", "")
            op_name = op.get("op", "")
            print_info(
                f"  [{op_name}] ns={ns} secs={secs} client={client} "
                f"desc={str(op.get('desc', ''))[:80]}"
            )

        if shown == 0:
            print_info("  (no ops matched filters)")

        path = str(self.export_json or "").strip()
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(result, fh, indent=2, default=str)
            print_success(f"Exported to {path}")

        print_success(f"Listed {shown} operation(s)")
        return True