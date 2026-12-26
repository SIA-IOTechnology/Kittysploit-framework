#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Entra ID app-only Graph token — session for post/azure Entra modules."""

from __future__ import annotations

import json
from typing import Any, Dict
from urllib.parse import urlencode

import requests

from kittysploit import *


class GraphSessionClient:
    """Minimal holder for Graph API access from post modules."""

    def __init__(self, access_token: str, tenant_id: str = "", client_id: str = ""):
        self.access_token = access_token
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            }
        )

    def get(self, path: str, **kwargs) -> requests.Response:
        url = path if path.startswith("https://") else f"https://graph.microsoft.com/v1.0/{path.lstrip('/')}"
        return self.session.get(url, timeout=kwargs.pop("timeout", 25), **kwargs)


class Module(Listener):
    __info__ = {
        "name": "Azure Microsoft Graph (app-only)",
        "description": (
            "Mint a client_credentials token for Microsoft Graph and register "
            "an azure_run_command-compatible Entra session for operator-side API post modules."
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "protocol": "https",
        "agent": {
            "chain": {
                "suggested_followups": [
                    "post/azure/gather/entra_app_registrations",
                    "post/azure/gather/entra_service_principals",
                    "post/azure/analyze/rbac_privesc_paths",
                ],
            },
        },
    }

    tenant_id = OptString("", "Entra tenant ID (GUID)", True)
    client_id = OptString("", "Application (client) ID", True)
    client_secret = OptString("", "Client secret", True)
    scope = OptString("https://graph.microsoft.com/.default", "OAuth2 scope", False)

    def run(self):
        tenant = str(self.tenant_id or "").strip()
        cid = str(self.client_id or "").strip()
        secret = str(self.client_secret or "")
        if not tenant or not cid or not secret:
            print_error("tenant_id, client_id, and client_secret are required")
            return False

        token_url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        body = urlencode(
            {
                "client_id": cid,
                "client_secret": secret,
                "scope": str(self.scope or "https://graph.microsoft.com/.default"),
                "grant_type": "client_credentials",
            }
        )
        r = requests.post(
            token_url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=25,
        )
        if r.status_code >= 400:
            print_error(f"Token request failed: HTTP {r.status_code} {r.text[:300]}")
            return False

        try:
            tok = r.json()
        except json.JSONDecodeError:
            print_error("Invalid token response")
            return False

        access = str(tok.get("access_token") or "")
        if not access:
            print_error("No access_token in response")
            return False

        client = GraphSessionClient(access, tenant_id=tenant, client_id=cid)
        probe = client.get("/organization?$top=1")
        if probe.status_code >= 400:
            print_warning(f"Graph probe returned HTTP {probe.status_code}")

        print_success("Microsoft Graph app-only session ready")
        target = f"entra-{tenant[:8]}"
        extra: Dict[str, Any] = {
            "graph_access_token": access,
            "tenant_id": tenant,
            "client_id": cid,
            "entra_graph": True,
            "graph_client": client,
            "session_type": "azure_run_command",
        }
        return (client, target, 443, extra)