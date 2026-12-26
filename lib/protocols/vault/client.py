#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""HashiCorp Vault HTTP API client for BIND sessions and post modules."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import requests


class VaultApiClient:
    def __init__(
        self,
        base_url: str,
        token: str = "",
        *,
        namespace: str = "",
        verify_ssl: bool = True,
        timeout: int = 20,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.token = (token or "").strip()
        self.namespace = (namespace or "").strip()
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.session.headers.setdefault("User-Agent", "KittySploit-Vault/1.0")
        if self.token:
            self.session.headers["X-Vault-Token"] = self.token
        if self.namespace:
            self.session.headers["X-Vault-Namespace"] = self.namespace

    def _url(self, path: str) -> str:
        return f"{self.base_url}/v1/{path.lstrip('/')}"

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = self._url(path)
        kwargs.setdefault("timeout", self.timeout)
        return self.session.request(method.upper(), url, **kwargs)

    def ping(self) -> Dict[str, Any]:
        r = self.request("GET", "sys/health")
        try:
            body = r.json() if r.text else {}
        except json.JSONDecodeError:
            body = {"raw": (r.text or "")[:500]}
        ok = r.status_code in (200, 429, 472, 473)
        return {"ok": ok, "status": r.status_code, "health": body}

    def token_lookup_self(self) -> Dict[str, Any]:
        r = self.request("GET", "auth/token/lookup-self")
        if r.status_code != 200:
            return {"ok": False, "status": r.status_code}
        try:
            return {"ok": True, "data": r.json().get("data") or {}}
        except json.JSONDecodeError:
            return {"ok": False, "status": r.status_code}

    def list_acl_policies(self) -> Dict[str, Any]:
        r = self.request("GET", "sys/policies/acl?list=true")
        if r.status_code != 200:
            return {"ok": False, "status": r.status_code, "keys": []}
        try:
            keys = (r.json().get("data") or {}).get("keys") or []
            return {"ok": True, "keys": [str(k).rstrip("/") for k in keys]}
        except json.JSONDecodeError:
            return {"ok": False, "keys": []}

    def list_secret_engines(self) -> Dict[str, Any]:
        r = self.request("GET", "sys/mounts")
        if r.status_code != 200:
            return {"ok": False, "status": r.status_code, "mounts": {}}
        try:
            mounts = (r.json().get("data") or {})
            return {"ok": True, "mounts": mounts if isinstance(mounts, dict) else {}}
        except json.JSONDecodeError:
            return {"ok": False, "mounts": {}}

    def list_kv_metadata(self, mount: str, prefix: str = "", max_keys: int = 50) -> Dict[str, Any]:
        mount = (mount or "secret").strip().rstrip("/")
        path = f"{mount}/metadata/{prefix}".rstrip("/")
        r = self.request("GET", f"{path}?list=true")
        if r.status_code != 200:
            return {"ok": False, "status": r.status_code, "keys": []}
        try:
            keys = (r.json().get("data") or {}).get("keys") or []
            return {"ok": True, "keys": [str(k) for k in keys][:max_keys]}
        except json.JSONDecodeError:
            return {"ok": False, "keys": []}