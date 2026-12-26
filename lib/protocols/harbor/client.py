#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import json
from typing import Any, Dict, List

import requests
from requests.auth import HTTPBasicAuth


class HarborApiClient:
    def __init__(
        self,
        base_url: str,
        username: str = "",
        password: str = "",
        *,
        verify_ssl: bool = True,
        timeout: int = 25,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.username = (username or "").strip()
        self.password = password or ""
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.session.auth = HTTPBasicAuth(self.username, self.password) if self.username else None
        self.session.headers.setdefault("User-Agent", "KittySploit-Harbor/1.0")

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = f"{self.base_url}/api/v2.0/{path.lstrip('/')}"
        kwargs.setdefault("timeout", self.timeout)
        return self.session.request(method.upper(), url, **kwargs)

    def ping(self) -> Dict[str, Any]:
        r = self.request("GET", "/systeminfo")
        if r.status_code == 200:
            try:
                return {"ok": True, "info": r.json()}
            except json.JSONDecodeError:
                return {"ok": True}
        r2 = self.request("GET", "/projects?page=1&page_size=1")
        return {"ok": r2.status_code == 200, "status": r2.status_code}

    def list_projects(self, max_items: int = 20) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/projects?page=1&page_size={max(1, max_items)}")
        if r.status_code != 200:
            return []
        try:
            return r.json() if isinstance(r.json(), list) else []
        except json.JSONDecodeError:
            return []

    def list_repositories(self, project_name: str, max_items: int = 25) -> List[Dict[str, Any]]:
        enc = requests.utils.quote(str(project_name or ""), safe="")
        r = self.request(
            "GET",
            f"/projects/{enc}/repositories?page=1&page_size={max(1, max_items)}",
        )
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    def list_robots(self, project_name: str) -> List[Dict[str, Any]]:
        enc = requests.utils.quote(str(project_name or ""), safe="")
        r = self.request("GET", f"/robots?project_name={enc}&page_size=50")
        if r.status_code != 200:
            return []
        try:
            payload = r.json()
            if isinstance(payload, list):
                return payload
            return (payload or {}).get("items") or []
        except json.JSONDecodeError:
            return []