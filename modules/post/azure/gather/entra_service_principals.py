#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List Entra service principals (Graph session or operator credential)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.post.azure import AzurePostMixin


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Entra Service Principals",
        "description": (
            "Enumerate service principals via Microsoft Graph "
            "(graph_bind session or DefaultAzureCredential)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "entra", "graph", "gather"],
        "agent": {
            "risk": "active",
            "approval_required": True,
            "chain": {
                "suggested_followups": [
                    "post/azure/gather/entra_app_registrations",
                    "post/azure/analyze/rbac_privesc_paths",
                ],
            },
        },
    }

    max_items = OptInteger(40, "Maximum principals", False)
    export_json = OptString("", "Optional JSON export", False)

    def _graph_get(self, path: str) -> dict:
        import requests

        sid = str(getattr(self.session_id, "value", None) or self.session_id or "").strip()
        token = ""
        if sid and self.framework:
            session = self.framework.session_manager.get_session(sid)
            if session and session.data.get("graph_access_token"):
                token = str(session.data["graph_access_token"])
        if not token:
            cred = self._azure_credential()
            token = cred.get_token("https://graph.microsoft.com/.default").token
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        url = path if path.startswith("https://") else f"https://graph.microsoft.com/v1.0/{path.lstrip('/')}"
        r = requests.get(url, headers=headers, timeout=25)
        return {"status": r.status_code, "json": r.json() if r.text else {}}

    def run(self):
        try:
            self._azure_require_sdk()
        except Exception:
            pass
        resp = self._graph_get(f"/servicePrincipals?$top={int(self.max_items or 40)}&$select=id,appId,displayName,servicePrincipalType")
        if resp["status"] >= 400:
            print_error(f"Graph request failed: HTTP {resp['status']}")
            return self.module_result(success=False, error=f"http_{resp['status']}")
        values = (resp.get("json") or {}).get("value") or []
        print_info("=" * 80)
        print_status(f"Service principals: {len(values)}")
        for row in values[:35]:
            print_info(f"  {row.get('displayName')} appId={row.get('appId')}")
        if self.export_json:
            path = str(self.export_json).lstrip("/")
            if self.write_out_dir(path, json.dumps(values, indent=2), quiet=True):
                print_success(f"Exported to {self.output_dir_path(path)}")
        return self.module_result(success=True, data={"servicePrincipals": values})