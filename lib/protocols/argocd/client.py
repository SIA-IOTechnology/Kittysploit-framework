#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import json
from typing import Any, Dict, List

import requests


class ArgoCdApiClient:
    def __init__(
        self,
        base_url: str,
        token: str = "",
        *,
        verify_ssl: bool = True,
        timeout: int = 25,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.token = (token or "").strip()
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.session.headers.setdefault("User-Agent", "KittySploit-ArgoCD/1.0")
        if self.token:
            self.session.headers["Authorization"] = f"Bearer {self.token}"

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = f"{self.base_url}/{path.lstrip('/')}"
        kwargs.setdefault("timeout", self.timeout)
        return self.session.request(method.upper(), url, **kwargs)

    def ping(self) -> Dict[str, Any]:
        r = self.request("GET", "/api/v1/session/userinfo")
        if r.status_code == 200:
            try:
                return {"ok": True, "user": r.json()}
            except json.JSONDecodeError:
                return {"ok": True}
        r2 = self.request("GET", "/api/version")
        return {"ok": r2.status_code == 200, "status": r2.status_code, "version": r2.text[:200]}

    def list_applications(self, max_items: int = 30) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v1/applications?limit={max(1, max_items)}")
        if r.status_code != 200:
            return []
        try:
            items = (r.json() or {}).get("items") or []
            return items if isinstance(items, list) else []
        except json.JSONDecodeError:
            return []

    def list_projects(self, max_items: int = 20) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v1/projects?limit={max(1, max_items)}")
        if r.status_code != 200:
            return []
        try:
            items = (r.json() or {}).get("items") or []
            return items if isinstance(items, list) else []
        except json.JSONDecodeError:
            return []

    def list_clusters(self, max_items: int = 20) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v1/clusters?limit={max(1, max_items)}")
        if r.status_code != 200:
            return []
        try:
            items = (r.json() or {}).get("items") or []
            return items if isinstance(items, list) else []
        except json.JSONDecodeError:
            return []