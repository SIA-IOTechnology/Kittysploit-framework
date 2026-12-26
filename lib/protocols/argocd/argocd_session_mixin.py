#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

from typing import Any, Dict, Optional

from lib.protocols.argocd.client import ArgoCdApiClient


class ArgoCdSessionMixin:
    _argocd_client: Optional[ArgoCdApiClient] = None

    def _session_id_value(self) -> str:
        sid = getattr(self, "session_id", "")
        return str(getattr(sid, "value", sid) or "").strip()

    def _argocd_session_data(self) -> Dict[str, Any]:
        sid = self._session_id_value()
        if not sid or not getattr(self, "framework", None):
            return {}
        session = self.framework.session_manager.get_session(sid)
        return dict(session.data) if session and session.data else {}

    def open_argocd(self) -> ArgoCdApiClient:
        if self._argocd_client:
            return self._argocd_client
        sid = self._session_id_value()
        if sid and getattr(self, "framework", None):
            session = self.framework.session_manager.get_session(sid)
            if session and session.data:
                lid = session.data.get("listener_id")
                if lid:
                    listener = getattr(self.framework, "active_listeners", {}).get(lid)
                    conns = getattr(listener, "_session_connections", None) or {}
                    c = conns.get(sid)
                    if isinstance(c, ArgoCdApiClient):
                        self._argocd_client = c
                        return c
        data = self._argocd_session_data()
        self._argocd_client = ArgoCdApiClient(
            str(data.get("base_url") or ""),
            str(data.get("token") or ""),
            verify_ssl=bool(data.get("verify_ssl", True)),
        )
        return self._argocd_client