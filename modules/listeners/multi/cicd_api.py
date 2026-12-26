#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CI/CD API listener — opens a post-exploitation session against Jenkins, GitLab, or GitHub.

Use after obtaining an API token or admin credentials on a pipeline server
(exploit, leaked glpat, Jenkins crumb+user, stolen PAT). Post modules then
enumerate pipeline variables, credential stores, and exposed CI YAML.
"""

from kittysploit import *
from lib.protocols.cicd.client import CicdApiClientBase


class Module(Listener):
    __info__ = {
        "name": "CI/CD API Listener",
        "description": (
            "Bind to a Jenkins, GitLab, or GitHub API using stolen or operator-supplied "
            "credentials and create a cicd session for post-exploitation."
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.CICD,
        "protocol": "http",
        "references": [
            "https://github.com/m14r41/PentestingEverything/tree/main/CI-CD%20Pentesting",
        ],
    }

    platform = OptChoice(
        "jenkins",
        "CI/CD platform",
        True,
        choices=["jenkins", "gitlab", "github", "bitbucket", "azure_devops"],
    )
    organization = OptString(
        "",
        "Azure DevOps organization (azure_devops only; or embed in base_url)",
        False,
    )
    rhost = OptString("127.0.0.1", "API host", True)
    rport = OptPort(443, "API port", True)
    use_ssl = OptBool(True, "Use HTTPS", False)
    base_url = OptString(
        "",
        "Override base URL (e.g. https://jenkins.corp:8080/) — empty = built from host/port/ssl",
        False,
    )
    token = OptString("", "API token (GitLab PRIVATE-TOKEN, GitHub PAT, Jenkins bearer)", False)
    username = OptString("", "Jenkins basic-auth username (optional)", False)
    password = OptString("", "Jenkins basic-auth password (optional)", False)
    verify_ssl = OptBool(True, "Verify TLS certificates", False)

    def run(self):
        platform = str(self.platform or "jenkins").strip().lower()
        host = str(self.rhost or "").strip()
        port = int(self.rport or 443)
        use_ssl = bool(self.use_ssl)
        explicit = str(self.base_url or "").strip()
        if explicit:
            base_url = explicit if explicit.endswith("/") else explicit + "/"
        else:
            scheme = "https" if use_ssl else "http"
            if (use_ssl and port == 443) or (not use_ssl and port == 80):
                base_url = f"{scheme}://{host}/"
            else:
                base_url = f"{scheme}://{host}:{port}/"

        factory_kwargs = {
            "base_url": base_url,
            "platform": platform,
            "token": str(self.token or ""),
            "username": str(self.username or ""),
            "password": str(self.password or ""),
            "verify_ssl": bool(self.verify_ssl),
        }
        if platform == "azure_devops":
            factory_kwargs["organization"] = str(self.organization or "")
        if platform == "bitbucket" and "api.bitbucket" not in base_url:
            if not explicit:
                base_url = "https://api.bitbucket.org/2.0/"
                factory_kwargs["base_url"] = base_url
        client = CicdApiClientBase.for_platform(platform, **factory_kwargs)
        print_status(f"Probing {platform} API at {base_url}")
        probe = client.ping()
        if not probe.get("ok"):
            print_error(f"CI/CD API probe failed: {probe}")
            return False

        user_label = ""
        if isinstance(probe.get("user"), dict):
            user_label = (
                probe["user"].get("username")
                or probe["user"].get("login")
                or probe["user"].get("name")
                or ""
            )
        print_success(f"Connected to {platform} API" + (f" as {user_label}" if user_label else ""))

        additional_data = {
            "host": host,
            "port": port,
            "use_ssl": use_ssl,
            "base_url": base_url,
            "platform": platform,
            "token": str(self.token or ""),
            "username": str(self.username or ""),
            "password": str(self.password or ""),
            "verify_ssl": bool(self.verify_ssl),
            "organization": str(self.organization or ""),
        }
        return (client, host, port, additional_data)