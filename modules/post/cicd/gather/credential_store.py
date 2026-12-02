#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enumerate Jenkins credential store and job config context."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.cicd.cicd_session_mixin import CicdSessionMixin
from lib.protocols.cicd.client import JenkinsApiClient


class Module(Post, CicdSessionMixin):
    __info__ = {
        "name": "CI/CD Credential Store Enumeration",
        "description": (
            "List Jenkins global credential metadata and sample job config snippets "
            "that reference credentialsIds."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.CICD,
        "tags": ["jenkins", "cicd", "credentials"],
        "agent": {
            "risk": "intrusive",
            "approval_required": True,
            "chain": {
                "suggested_followups": [
                    "post/cicd/manage/script_console",
                ],
            },
        },
    }

    max_jobs = OptInteger(15, "Jobs to pull config snippets from", False)

    def check(self):
        if self.cicd_platform != "jenkins":
            print_warning("Credential store enumeration targets Jenkins; continuing anyway")
        client = self.open_cicd()
        return bool(client.ping().get("ok"))

    def run(self):
        client = self.open_cicd()
        if self.cicd_platform != "jenkins":
            print_error("This module requires a Jenkins cicd session")
            return False
        api = client if isinstance(client, JenkinsApiClient) else JenkinsApiClient(
            client.base_url,
            token=client.token,
            username=client.username,
            password=client.password,
            verify_ssl=client.session.verify,
        )

        credentials = api.list_credential_store()
        jobs = api.list_jobs(int(self.max_jobs or 15))
        context = []
        for job in jobs:
            url = str(job.get("url") or "")
            if not url:
                continue
            snippet = api.job_config_snippet(url, limit=2500)
            if "credentialsId" in snippet or "credentials(" in snippet:
                context.append(
                    {
                        "job": job.get("name"),
                        "url": url,
                        "snippet": snippet[:1200],
                    }
                )

        print_info("=" * 80)
        print_status(f"Jenkins credentials in store: {len(credentials)}")
        for cred in credentials[:25]:
            print_info(f"  [{cred.get('typeName')}] {cred.get('id')} — {cred.get('description', '')[:60]}")

        for item in context[:10]:
            print_info(f"  job {item['job']} references credentials in config")

        return self.module_result(
            success=True,
            data={"credentials": credentials, "job_context": context},
        )