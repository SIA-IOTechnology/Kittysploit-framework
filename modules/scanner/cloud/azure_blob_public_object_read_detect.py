#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Détection lecture anonyme blob Azure (check-only)."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):

    __info__ = {
        "name": "Azure Blob public object read detect",
        "description": "Checks anonymous read on a blob path only when the host/response looks like Azure Blob.",
        "author": ["KittySploit Team"],
        "severity": "medium",
        "modules": [
            "auxiliary/azure/blob_file_download",
            "auxiliary/azure/blob_sensitive_pattern_scan",
            "auxiliary/azure/azure_exposure_path_prioritizer",
        ],
        "tags": ["cloud", "scanner", "azure", "blob", "misconfig", "public"],
    'agent': {
        'risk': 'active',
        'effects': ['network_probe'],
        'expected_requests': 2,
        'reversible': True,
        'approval_required': False,
        'produces': ['tech_hints', 'risk_signals', 'endpoints'],
        'cost': 1.0,
        'noise': 0.5,
        'value': 1.0,
        'requires':         {'min_endpoints': 0,
         'min_params': 0,
         'tech_hints_any': [],
         'tech_hints_all': [],
         'specializations_any': [],
         'risk_signals_any': [],
         'auth_session': False,
         'capabilities_any': [],
         'capabilities_all': [],
         'confidence_min': {},
         'confidence_min_any': {},
         'endpoint_pattern_any': [],
         'param_any': [],
         'api_surface_ready': False},
        'chain':         {'produces_capabilities': [],
         'consumes_capabilities': [],
         'option_bindings': {},
         'suggested_followups': []},
    },
    }

    blob_path = OptString("/index.html", "Blob path to test (e.g. /dump.sql)", required=False)
    timeout = OptString("5", "HTTP timeout in seconds", required=False)

    def _to_int(self, value, default_value):
        try:
            return max(1, int(str(value).strip()))
        except Exception:
            return default_value

    def _host_looks_like_azure_blob(self):
        host = str(getattr(self, "target", "") or "").strip().lower()
        if not host:
            return False
        return ".blob.core.windows.net" in host or ".dfs.core.windows.net" in host

    def _response_looks_like_azure_blob(self, response):
        if not response:
            return False
        headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
        if any(k.startswith("x-ms-") for k in headers):
            return True
        server = headers.get("server", "").lower()
        if "windows-azure-blob" in server or "azure-storage" in server:
            return True
        body = (response.text or "").lower()
        if "x-ms-error-code" in body or "enumerationresults" in body:
            return True
        return self._host_looks_like_azure_blob()

    def run(self):
        path = str(self.blob_path or "/index.html").strip()
        if not path.startswith("/"):
            path = "/" + path
        timeout_seconds = self._to_int(self.timeout, 5)
        r = self.http_request(method="HEAD", path=path, allow_redirects=False, timeout=timeout_seconds)
        if not r or r.status_code in (400, 405, 501):
            # Fallback minimal GET for servers not handling HEAD.
            r = self.http_request(
                method="GET",
                path=path,
                allow_redirects=False,
                timeout=timeout_seconds,
                headers={"Range": "bytes=0-0"},
            )
        if not r:
            return False
        if r.status_code not in (200, 206):
            return False
        if not self._response_looks_like_azure_blob(r):
            return False
        if r.status_code == 200:
            size = str((r.headers or {}).get("Content-Length", "unknown"))
            self.set_info(
                severity="high",
                reason=f"Anonymous Azure blob read on {path} (content-length={size}, Blob surface confirmed)",
            )
            return True
        self.set_info(
            severity="high",
            reason=f"Anonymous Azure blob ranged-read on {path} (Blob surface confirmed)",
        )
        return True