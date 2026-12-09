#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detect exposed WordPress REST API (wp-json) and common leaky routes."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.wordpress import Wordpress


class Module(Scanner, Http_client, Wordpress):
    __info__ = {
        "name": "WordPress REST API Exposure",
        "description": "Detects public /wp-json index, wp/v2 users, and route namespaces.",
        "author": ["KittySploit Team"],
        "severity": "medium",
        "tags": ["web", "scanner", "wordpress", "wp", "api", "headers", "security"],
        "agent": {
            "risk": "read",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals", "endpoints"],
        },
    }

    def _get_json_object(self, path: str):
        response = self.http_request(method="GET", path=path, allow_redirects=True)
        if not response or int(getattr(response, "status_code", 0) or 0) != 200:
            return None
        if self.wp_looks_like_frontend_shell(response, path):
            return None
        text = (getattr(response, "text", None) or "").lstrip()
        if not text or text.startswith("<"):
            return None
        try:
            payload = response.json()
        except json.JSONDecodeError:
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                return None
        return payload if isinstance(payload, (dict, list)) else None

    def run(self):
        findings: list[str] = []
        index_response = self.http_request(method="GET", path="/wp-json/", allow_redirects=True)
        index = self.wp_parse_rest_index(index_response)
        if isinstance(index, dict):
            namespaces = index.get("namespaces")
            ns_count = len(namespaces) if isinstance(namespaces, list) else 0
            findings.append(f"REST index exposes {ns_count} namespace(s)")
            routes = index.get("routes") if isinstance(index.get("routes"), dict) else {}
            if "/wp/v2/users" in routes:
                findings.append("route /wp/v2/users registered")

        users = self._get_json_object("/wp-json/wp/v2/users")
        if isinstance(users, list) and users:
            sample = users[0] if isinstance(users[0], dict) else {}
            if sample.get("id") is not None and (sample.get("slug") or sample.get("name")):
                uname = str(sample.get("slug") or sample.get("name") or "")
                findings.append(
                    f"wp/v2/users lists {len(users)} user(s)" + (f" (e.g. {uname})" if uname else "")
                )

        types = self._get_json_object("/wp-json/wp/v2/types")
        if isinstance(types, dict) and types and any(k in types for k in ("post", "page", "attachment")):
            keys = ", ".join(sorted(types.keys())[:8])
            findings.append(f"wp/v2/types: {keys}")

        if not findings:
            return False

        self.set_info(
            severity="medium" if "users lists" in " ".join(findings) else "low",
            reason="WordPress REST API exposed",
            detail="; ".join(findings),
            paths=["/wp-json/", "/wp-json/wp/v2/users"],
        )
        return True