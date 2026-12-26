#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

from typing import Any, Dict, Optional

from lib.protocols.vault.client import VaultApiClient


class VaultSessionMixin:
    _vault_client: Optional[VaultApiClient] = None

    def _session_id_value(self) -> str:
        if not hasattr(self, "session_id"):
            return ""
        sid = getattr(self, "session_id")
        return str(getattr(sid, "value", sid) or "").strip()

    def _vault_session_data(self) -> Dict[str, Any]:
        sid = self._session_id_value()
        if not sid or not getattr(self, "framework", None):
            return {}
        session = self.framework.session_manager.get_session(sid)
        return dict(session.data) if session and session.data else {}

    def open_vault(self) -> VaultApiClient:
        if self._vault_client:
            return self._vault_client
        listener_client = self._vault_client_from_listener()
        if listener_client:
            self._vault_client = listener_client
            return listener_client
        data = self._vault_session_data()
        self._vault_client = VaultApiClient(
            str(data.get("base_url") or data.get("vault_addr") or ""),
            str(data.get("token") or data.get("vault_token") or ""),
            namespace=str(data.get("namespace") or ""),
            verify_ssl=bool(data.get("verify_ssl", True)),
        )
        return self._vault_client

    def _vault_client_from_listener(self) -> Optional[VaultApiClient]:
        sid = self._session_id_value()
        if not sid or not getattr(self, "framework", None):
            return None
        session = self.framework.session_manager.get_session(sid)
        if not session or not session.data:
            return None
        lid = session.data.get("listener_id")
        if lid and hasattr(self.framework, "active_listeners"):
            listener = self.framework.active_listeners.get(lid)
            conns = getattr(listener, "_session_connections", None) or {}
            client = conns.get(sid)
            if isinstance(client, VaultApiClient):
                return client
        raw = session.data.get("vault_client")
        return raw if isinstance(raw, VaultApiClient) else None