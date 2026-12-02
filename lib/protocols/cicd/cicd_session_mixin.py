#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Mixin resolving platform CI/CD API clients from active sessions."""

from __future__ import annotations

from typing import Any, Dict, Optional

from lib.protocols.cicd.client import CicdApiClientBase
from lib.protocols.cicd.secrets import CicdPipelineSecretsScanner


class CicdSessionResolver:
    """Base session resolution (subclass or combine with CicdSecretsMixin)."""

    _cicd_client: Optional[CicdApiClientBase] = None

    def _session_id_value(self) -> str:
        if not hasattr(self, "session_id"):
            return ""
        session_id_attr = getattr(self, "session_id")
        if hasattr(session_id_attr, "value"):
            return str(session_id_attr.value or "").strip()
        return str(session_id_attr or "").strip()

    def _cicd_session_data(self) -> Dict[str, Any]:
        session_id_value = self._session_id_value()
        if not session_id_value or not getattr(self, "framework", None):
            return {}
        session = self.framework.session_manager.get_session(session_id_value)
        if not session or not session.data:
            return {}
        return dict(session.data)

    def _client_from_listener(self) -> Optional[CicdApiClientBase]:
        session_id_value = self._session_id_value()
        if not session_id_value or not getattr(self, "framework", None):
            return None
        session = self.framework.session_manager.get_session(session_id_value)
        if not session or not session.data:
            return None
        listener_id = session.data.get("listener_id")
        if listener_id and hasattr(self.framework, "active_listeners"):
            listener = self.framework.active_listeners.get(listener_id)
            if listener and hasattr(listener, "_session_connections"):
                candidate = listener._session_connections.get(session_id_value)
                if isinstance(candidate, CicdApiClientBase):
                    return candidate
        return None

    def build_cicd_client(self, data: Optional[Dict[str, Any]] = None) -> CicdApiClientBase:
        data = data or self._cicd_session_data()
        base_url = str(data.get("base_url") or "").strip()
        if not base_url:
            host = str(data.get("host") or "").strip()
            port = int(data.get("port") or 443)
            scheme = "https" if data.get("use_ssl", True) else "http"
            if port in (80, 443):
                base_url = f"{scheme}://{host}/"
            else:
                base_url = f"{scheme}://{host}:{port}/"
        return CicdApiClientBase.for_platform(
            str(data.get("platform") or "jenkins"),
            base_url=base_url,
            platform=str(data.get("platform") or "jenkins"),
            token=str(data.get("token") or ""),
            username=str(data.get("username") or ""),
            password=str(data.get("password") or ""),
            verify_ssl=bool(data.get("verify_ssl", True)),
        )


class CicdSessionMixin(CicdSessionResolver):
    """Open or reuse the API client for the active cicd session."""

    def open_cicd(self) -> CicdApiClientBase:
        if self._cicd_client:
            return self._cicd_client
        existing = self._client_from_listener()
        if existing:
            self._cicd_client = existing
            return existing
        self._cicd_client = self.build_cicd_client()
        return self._cicd_client

    @property
    def cicd_platform(self) -> str:
        return str(self._cicd_session_data().get("platform") or "jenkins")


class CicdSecretsMixin(CicdSessionMixin):
    """Combines session access with CicdPipelineSecretsScanner (override scanner class)."""

    secrets_scanner_class = CicdPipelineSecretsScanner

    def pipeline_secrets_scanner(self) -> CicdPipelineSecretsScanner:
        return self.secrets_scanner_class()