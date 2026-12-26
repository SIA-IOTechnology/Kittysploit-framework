#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.argocd.client import ArgoCdApiClient


class Module(Listener):
    __info__ = {
        "name": "Argo CD API",
        "description": "Bind to Argo CD with a bearer token and open a gitops session",
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.ARGOCD,
        "protocol": "https",
        "agent": {
            "chain": {
                "suggested_followups": [
                    "post/gitops/gather/applications",
                    "post/gitops/gather/clusters",
                    "post/gitops/gather/repository_surface",
                ],
            },
        },
    }

    base_url = OptString("", "Argo CD URL (https://argocd.example)", True)
    auth_token = OptString("", "Bearer token (argocd account generate-token)", True)
    verify_ssl = OptBool(True, "Verify TLS", False)

    def run(self):
        base = str(self.base_url or "").strip().rstrip("/")
        token = str(self.auth_token or "").strip()
        if not base or not token:
            print_error("base_url and auth_token required")
            return False

        client = ArgoCdApiClient(base, token, verify_ssl=bool(self.verify_ssl))
        probe = client.ping()
        if not probe.get("ok"):
            print_error(f"Argo CD probe failed: {probe}")
            return False

        apps = client.list_applications(5)
        print_success(f"Argo CD API OK — visible applications: {len(apps)}")

        host = base.replace("https://", "").replace("http://", "").split("/")[0]
        port = 443 if base.startswith("https") else 80
        if ":" in host:
            host, _, ps = host.partition(":")
            port = int(ps) if ps.isdigit() else port

        extra = {
            "base_url": base,
            "token": token,
            "verify_ssl": bool(self.verify_ssl),
            "application_count_hint": len(apps),
        }
        return (client, host, int(port), extra)