#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

from typing import Any, Dict, Optional

from lib.protocols.harbor.client import HarborApiClient


class HarborSessionMixin:
    _harbor_client: Optional[HarborApiClient] = None

    def _session_id_value(self) -> str:
        sid = getattr(self, "session_id", "")
        return str(getattr(sid, "value", sid) or "").strip()

    def _harbor_session_data(self) -> Dict[str, Any]:
        sid = self._session_id_value()
        if not sid or not getattr(self, "framework", None):
            return {}
        session = self.framework.session_manager.get_session(sid)
        return dict(session.data) if session and session.data else {}

    def open_harbor(self) -> HarborApiClient:
        if self._harbor_client:
            return self._harbor_client
        sid = self._session_id_value()
        if sid and getattr(self, "framework", None):
            session = self.framework.session_manager.get_session(sid)
            if session and session.data:
                lid = session.data.get("listener_id")
                if lid:
                    listener = getattr(self.framework, "active_listeners", {}).get(lid)
                    conns = getattr(listener, "_session_connections", None) or {}
                    c = conns.get(sid)
                    if isinstance(c, HarborApiClient):
                        self._harbor_client = c
                        return c
        data = self._harbor_session_data()
        self._harbor_client = HarborApiClient(
            str(data.get("base_url") or ""),
            str(data.get("username") or ""),
            str(data.get("password") or ""),
            verify_ssl=bool(data.get("verify_ssl", True)),
        )
        return self._harbor_client