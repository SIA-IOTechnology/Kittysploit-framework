#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Review Amazon GuardDuty detector status in the session region."""

from __future__ import annotations

import json
import re

from kittysploit import *

_REGION = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+")


class Module(Post):
    __info__ = {
        "name": "AWS GuardDuty Config Audit",
        "description": (
            "List GuardDuty detectors, enabled data sources, and finding publication "
            "frequency for the session's AWS region."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AWS,
        "tags": ["aws", "guardduty", "detection", "audit"],
        "agent": {"risk": "passive", "approval_required": False},
    }

    region = OptString("", "Region (empty uses session default)", False)

    def _json(self, svc: str, args: str) -> dict:
        scope = ""
        reg = str(self.region or "").strip()
        if reg and _REGION.fullmatch(reg):
            scope = f" --region {reg}"
        out = self.cmd_execute(f"aws {svc} {args}{scope} --output json --no-cli-pager 2>/dev/null")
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
        print_status("GuardDuty configuration audit")

        listing = self._json("guardduty", "list-detectors")
        ids = listing.get("DetectorIds") or []
        if not ids:
            print_warning("No detectors visible (disabled, other region, or guardduty:ListDetectors denied)")
            return self.module_result(success=True, data={"detectors": []})

        rows = []
        for det_id in ids[:5]:
            detail = self._json("guardduty", f"get-detector --detector-id {json.dumps(det_id)}")
            rows.append(
                {
                    "id": det_id,
                    "status": detail.get("Status"),
                    "finding_publish_frequency": detail.get("FindingPublishingFrequency"),
                    "data_sources": detail.get("DataSources") or detail.get("Features"),
                }
            )

        print_table(
            ["Detector", "Status", "Publish frequency"],
            [(r["id"], r.get("status", ""), r.get("finding_publish_frequency", "")) for r in rows],
        )
        return self.module_result(success=True, data={"detectors": rows})