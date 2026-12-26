#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List Entra ID application registrations via Microsoft Graph (operator credential)."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from kittysploit import *
from lib.post.azure import AzurePostMixin


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Entra App Registrations",
        "description": (
            "Enumerate application registrations (appId, displayName, keyCredentials count) "
            "using the operator DefaultAzureCredential against Microsoft Graph."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "entra", "graph", "gather"],
        "agent": {
            "risk": "active",
            "approval_required": True,
            "chain": {
                "suggested_followups": [
                    "post/azure/gather/role_assignments",
                    "post/azure/analyze/rbac_privesc_paths",
                ],
            },
        },
    }

    max_apps = OptInteger(40, "Maximum applications to list", False)
    export_json = OptString("", "Optional JSON export", False)

    def run(self):
        access = ""
        sid = str(getattr(self.session_id, "value", None) or self.session_id or "").strip()
        if sid and self.framework and hasattr(self.framework, "session_manager"):
            session = self.framework.session_manager.get_session(sid)
            if session and session.data.get("graph_access_token"):
                access = str(session.data.get("graph_access_token") or "")
        if not access:
            try:
                self._azure_require_sdk()
                cred = self._azure_credential()
                token = cred.get_token("https://graph.microsoft.com/.default")
                access = getattr(token, "token", "") or ""
            except Exception as exc:
                print_error(f"Graph token failed: {exc}")
                return self.module_result(success=False, error=str(exc))

        import requests

        headers = {"Authorization": f"Bearer {access}", "Accept": "application/json"}
        url = (
            "https://graph.microsoft.com/v1.0/applications"
            f"?$top={int(self.max_apps or 40)}&$select=id,appId,displayName,passwordCredentials,keyCredentials,signInAudience"
        )
        resp = requests.get(url, headers=headers, timeout=25)
        if resp.status_code >= 400:
            print_error(f"Graph applications request failed: HTTP {resp.status_code}")
            return self.module_result(success=False, error=f"http_{resp.status_code}")

        payload = resp.json()
        apps: List[Dict[str, Any]] = payload.get("value") or []
        print_info("=" * 80)
        print_status(f"Entra applications: {len(apps)}")
        rows = []
        for app in apps:
            pwd = len(app.get("passwordCredentials") or [])
            keys = len(app.get("keyCredentials") or [])
            rows.append((app.get("displayName", ""), app.get("appId", ""), str(pwd), str(keys)))
        if rows:
            print_table(["Display name", "App ID", "Secrets", "Certs"], rows[:35])

        risky = [a for a in apps if (a.get("passwordCredentials") or [])]
        if risky:
            print_warning(f"{len(risky)} app(s) with client secrets configured")

        if self.export_json:
            path = str(self.export_json).lstrip("/")
            if self.write_out_dir(path, json.dumps(apps, indent=2), quiet=True):
                print_success(f"Exported to {self.output_dir_path(path)}")

        return self.module_result(success=True, data={"applications": apps})