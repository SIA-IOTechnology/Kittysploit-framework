#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trigger a GitLab pipeline via trigger token (lab / approval)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.cicd.cicd_session_mixin import CicdSessionMixin
from lib.protocols.cicd.client import GitlabApiClient


class Module(Post, CicdSessionMixin):
    __info__ = {
        "name": "GitLab Pipeline Trigger",
        "description": "POST /trigger/pipeline using a CI trigger token.",
        "author": "KittySploit Team",
        "session_type": SessionType.CICD,
        "tags": ["gitlab", "cicd", "pipeline"],
        "agent": {
            "risk": "intrusive",
            "effects": ["active_exploitation"],
            "approval_required": True,
        },
    }

    project_id = OptInteger(0, "GitLab project ID", True)
    ref = OptString("main", "Git ref to build", False)
    trigger_token = OptString("", "Pipeline trigger token", True)
    variables_json = OptString("", 'Optional JSON object of CI variables, e.g. {"FOO":"bar"}', False)
    dry_run = OptBool(True, "Validate inputs without triggering", False)

    def check(self):
        return self.cicd_platform == "gitlab" and int(self.project_id or 0) > 0

    def run(self):
        if self.cicd_platform != "gitlab":
            print_error("GitLab session required")
            return False
        pid = int(self.project_id or 0)
        token = str(self.trigger_token or "").strip()
        ref = str(self.ref or "main").strip()
        variables = None
        raw_vars = str(self.variables_json or "").strip()
        if raw_vars:
            try:
                variables = json.loads(raw_vars)
            except json.JSONDecodeError as exc:
                print_error(f"variables_json invalid: {exc}")
                return False

        if bool(self.dry_run):
            print_warning("dry_run=true — pipeline not triggered")
            print_info(f"Would trigger project {pid} ref={ref}")
            return self.module_result(success=True, data={"dry_run": True, "project_id": pid, "ref": ref})

        client = self.open_cicd()
        api = client if isinstance(client, GitlabApiClient) else client
        result = api.trigger_pipeline(pid, ref, token, variables=variables)
        if result.get("ok"):
            print_success("Pipeline trigger accepted")
            print_info(str(result.get("body"))[:2000])
        else:
            print_error(f"Trigger failed HTTP {result.get('status')}")
        return self.module_result(success=bool(result.get("ok")), data=result)