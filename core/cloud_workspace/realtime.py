"""WebSocket client for Pro workspace live events (dev / optional)."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, AsyncIterator, Callable, Optional
from urllib.parse import quote, urlencode, urlparse, urlunparse

logger = logging.getLogger(__name__)


def live_ws_url(api_base_url: str, workspace_id: str, api_token: str) -> str:
    """Turn http(s) API base into ws(s) live endpoint."""
    parsed = urlparse(api_base_url.rstrip("/"))
    scheme = "wss" if parsed.scheme == "https" else "ws"
    netloc = parsed.netloc
    path = f"/v1/workspaces/{quote(workspace_id)}/live"
    query = urlencode({"token": api_token})
    return urlunparse((scheme, netloc, path, "", query, ""))


async def iter_live_events(
    api_base_url: str,
    workspace_id: str,
    api_token: str,
    *,
    on_event: Optional[Callable[[dict], None]] = None,
) -> AsyncIterator[dict]:
    try:
        import websockets
    except ImportError as exc:
        raise RuntimeError("Install websockets: pip install websockets") from exc

    url = live_ws_url(api_base_url, workspace_id, api_token)
    async with websockets.connect(url, ping_interval=20, ping_timeout=20) as ws:
        async for raw in ws:
            try:
                msg = json.loads(raw) if isinstance(raw, str) else json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, TypeError):
                continue
            if on_event:
                on_event(msg)
            yield msg


async def run_live_until_cancelled(
    api_base_url: str,
    workspace_id: str,
    api_token: str,
    on_event: Callable[[dict], None],
) -> None:
    async for _ in iter_live_events(api_base_url, workspace_id, api_token, on_event=on_event):
        pass


def watch_blocking(
    api_base_url: str,
    workspace_id: str,
    api_token: str,
    on_event: Callable[[dict], None],
) -> None:
    """Blocking loop for console `pro watch`."""
    try:
        asyncio.run(
            run_live_until_cancelled(api_base_url, workspace_id, api_token, on_event)
        )
    except KeyboardInterrupt:
        return