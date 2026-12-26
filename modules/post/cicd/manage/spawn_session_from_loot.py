#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Open a CICD API session from tokens found in loot or inline scan output."""

from __future__ import annotations

import json
from pathlib import Path

from kittysploit import *
from core.framework.base_module import ModuleResult
from lib.protocols.cicd.loot_token_bridge import LootTokenBridge


class Module(Post):
    __info__ = {
        "name": "Spawn CI/CD session from loot",
        "description": (
            "Parse scanner/exploit loot for glpat/ghp/Jenkins API tokens and "
            "BIND listeners/multi/cicd_api to register an authenticated cicd session."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.CICD,
        "tags": ["cicd", "loot", "bind", "chain"],
        "agent": {
            "risk": "intrusive",
            "effects": ["credential_access"],
            "approval_required": True,
            "produces": ["authenticated_session"],
            "chain": {
                "consumes_capabilities": ["cicd_secrets"],
                "produces_capabilities": ["cicd_token"],
                "suggested_followups": [
                    "post/cicd/gather/scan_pipeline_secrets",
                    "post/cicd/gather/credential_store",
                ],
            },
        },
    }

    session_id = OptString(
        "",
        "Optional existing session (unused; module creates a new CICD session)",
        False,
        advanced=True,
    )
    target = OptString("", "Host or URL if base_url empty", False)
    base_url = OptString("", "CI/CD base URL (e.g. https://gitlab.example/)", False)
    platform = OptChoice(
        "gitlab",
        "Platform to authenticate as",
        False,
        choices=["gitlab", "github", "jenkins", "bitbucket", "azure_devops"],
    )
    token = OptString("", "Override token (skip loot parsing)", False)
    loot_path = OptString("", "Loot JSON/text path relative to output dir", False)
    inline_text = OptString("", "Raw text/YAML to parse when loot_path empty", False)
    verify_ssl = OptBool(True, "Verify TLS on API calls", False)

    def __init__(self, framework=None):
        super().__init__(framework)
        self.cicd_session_id = ""

    def check(self):
        return bool(
            str(self.base_url or "").strip()
            or str(self.target or "").strip()
            or str(self.token or "").strip()
        )

    def run(self):
        self.cicd_session_id = ""
        bridge = LootTokenBridge()
        token = str(self.token or "").strip()
        platform = str(self.platform or "gitlab").strip().lower()
        base_url = str(self.base_url or "").strip()
        if not base_url:
            host = str(self.target or "").strip()
            if host:
                base_url = host if "://" in host else f"https://{host}/"
            else:
                print_error("base_url or target is required")
                return False
        if not base_url.endswith("/"):
            base_url += "/"

        if not token:
            blobs: list[str] = []
            inline = str(self.inline_text or "").strip()
            if inline:
                blobs.append(inline)
            loot = str(self.loot_path or "").strip()
            if loot:
                root = Path(self.output_dir_path(loot)) if hasattr(self, "output_dir_path") else Path(loot)
                if not root.is_file() and hasattr(self, "framework"):
                    try:
                        root = Path(self.framework.output_dir) / loot.lstrip("/")
                    except Exception:
                        pass
                payload = bridge.read_loot_file(root)
                if payload is None:
                    print_warning(f"Loot file not found: {loot}")
                elif isinstance(payload, str):
                    blobs.append(payload)
                else:
                    for row in bridge.parse_findings_json(payload):
                        token = row.get("token") or token
                        platform = row.get("platform") or platform
                        break
                    if not token:
                        blobs.append(json.dumps(payload))
            for blob in blobs:
                for row in bridge.extract_cicd_tokens(blob):
                    token = row.get("token") or ""
                    platform = row.get("platform") or platform
                    if token:
                        break
                if token:
                    break

        if not token:
            print_error("No CI/CD token found in loot or inline_text")
            return False

        print_status(f"Opening {platform} session at {base_url}")
        session_id = bridge.spawn_cicd_session(
            self.framework,
            platform=platform,
            base_url=base_url,
            token=token,
            verify_ssl=bool(self.verify_ssl),
        )
        if not session_id:
            print_error("Failed to create CICD session")
            return False

        self.cicd_session_id = session_id
        print_success(f"CICD session: {session_id}")
        print_info(f"Next: set session_id {session_id} && post/cicd/gather/scan_pipeline_secrets")
        return ModuleResult(success=True, session_id=session_id, data={"platform": platform})