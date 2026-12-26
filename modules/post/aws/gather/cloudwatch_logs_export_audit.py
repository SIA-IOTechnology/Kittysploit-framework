#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Audit CloudWatch Logs groups and subscription filters (detection / exfil paths)."""

from __future__ import annotations

import json
import re

from kittysploit import *

_REGION = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+")


class Module(Post):
    __info__ = {
        "name": "AWS CloudWatch Logs Export Audit",
        "description": (
            "Enumerate log groups (retention, KMS) and subscription filters that may forward "
            "logs to Lambda, Kinesis, or Firehose."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AWS,
        "tags": ["aws", "cloudwatch", "logging", "audit"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {"suggested_followups": ["post/aws/gather/cloudtrail_logging_audit"]},
        },
    }

    region = OptString("", "Region (empty uses session default)", False)
    max_groups = OptInteger(25, "Maximum log groups to inspect", False)

    def _json(self, args: str) -> dict:
        reg = str(self.region or "").strip()
        scope = f" --region {reg}" if reg and _REGION.fullmatch(reg) else ""
        out = self.cmd_execute(f"aws logs {args}{scope} --output json --no-cli-pager 2>/dev/null")
        try:
            return json.loads(out or "")
        except json.JSONDecodeError:
            return {}

    def run(self):
        reg = str(self.region or "").strip()
        if reg and not _REGION.fullmatch(reg):
            print_error("Invalid AWS region")
            return self.module_result(success=False, error="bad region")

        print_info("=" * 80)
        print_status("CloudWatch Logs export audit")

        groups_page = self._json("describe-log-groups --limit 50")
        groups = (groups_page.get("logGroups") or [])[: int(self.max_groups or 25)]
        if not groups:
            print_warning("No log groups returned")
            return self.module_result(success=True, data={"groups": []})

        rows = []
        for grp in groups:
            name = grp.get("logGroupName") or ""
            if not name:
                continue
            subs = self._json(f"describe-subscription-filters --log-group-name {json.dumps(name)}")
            filters = subs.get("subscriptionFilters") or []
            rows.append(
                {
                    "name": name,
                    "retention_days": grp.get("retentionInDays"),
                    "kms": grp.get("kmsKeyId"),
                    "subscription_count": len(filters),
                    "destinations": [f.get("destinationArn") for f in filters[:3]],
                }
            )

        print_table(
            ["Log group", "Retention", "Subscriptions"],
            [
                (r["name"][-55:], str(r.get("retention_days") or "∞"), str(r.get("subscription_count")))
                for r in rows[:30]
            ],
        )
        forwarded = [r for r in rows if r.get("subscription_count")]
        if forwarded:
            print_warning(f"{len(forwarded)} log group(s) with active subscription filters")

        return self.module_result(success=True, data={"groups": rows})