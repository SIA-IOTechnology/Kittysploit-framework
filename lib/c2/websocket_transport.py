#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Sync socket-like adapter around an asyncio websockets server protocol."""

from __future__ import annotations

import asyncio
import os
import queue
import socket
import threading
from typing import Any, Callable, Optional

from lib.c2.websocket_diagnostics import log_websocket_event


def websocket_open(ws: Any) -> bool:
    if ws is None:
        return False
    state = getattr(ws, "state", None)
    if state is not None:
        try:
            from websockets.protocol import State

            return state is State.OPEN
        except Exception:
            pass
        return str(state).endswith("OPEN")
    return bool(getattr(ws, "open", False))


class SyncWebSocketWrapper:
    """Wraps an async WebSocket to provide sync sendall/recv/settimeout for ClassicShell."""

    websocket_line_mode = True

    def __init__(self, ws, loop, *, session_id: str = "", peer: str = ""):
        self._ws = ws
        self._loop = loop
        self._session_id = str(session_id or "")
        self._peer = str(peer or "")
        self._recv_queue: queue.Queue = queue.Queue()
        self._timeout = 30.0
        self._closed = False
        self.last_close_event: Optional[dict] = None
        self._on_transport_lost: Optional[Callable[[], None]] = None
        self._recv_thread = threading.Thread(target=self._recv_worker, daemon=True)
        self._recv_thread.start()

    def bind_transport_lost_callback(self, callback: Optional[Callable[[], None]]) -> None:
        self._on_transport_lost = callback

    def bind_session(self, session_id: str, peer: str = "") -> None:
        if session_id:
            self._session_id = str(session_id)
        if peer:
            self._peer = str(peer)

    def _log(self, event: str, *, exc: Optional[BaseException] = None, detail: str = "", console: bool = False) -> None:
        row = log_websocket_event(
            event,
            session_id=self._session_id,
            peer=self._peer,
            exc=exc,
            ws=self._ws,
            detail=detail,
            console_key=f"{self._session_id}:{self._peer}",
            emit_console=console,
        )
        if event in ("recv_worker_eof", "recv_worker_error", "operator_close"):
            self.last_close_event = row

    def _release_handler(self) -> None:
        fut = getattr(self._ws, "_ks_handler_done", None)
        if fut is not None and not fut.done():
            try:
                self._loop.call_soon_threadsafe(fut.set_result, None)
            except Exception:
                pass

    def _recv_worker(self) -> None:
        while not self._closed and websocket_open(self._ws):
            try:
                future = asyncio.run_coroutine_threadsafe(self._ws.recv(), self._loop)
                data = future.result(timeout=120.0)
                if data is None:
                    self._log("recv_worker_eof", console=True)
                    break
                if isinstance(data, str):
                    data = data.encode("utf-8")
                self._recv_queue.put(data)
            except (asyncio.TimeoutError, TimeoutError):
                if self._closed:
                    break
                continue
            except Exception as exc:
                if self._closed:
                    break
                self._closed = True
                self._log("recv_worker_error", exc=exc, console=True)
                try:
                    self._recv_queue.put(None)
                except Exception:
                    pass
                if self._on_transport_lost:
                    try:
                        self._on_transport_lost()
                    except Exception:
                        pass
                break
        self._release_handler()

    def sendall(self, data) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        if self._closed or not websocket_open(self._ws):
            raise BrokenPipeError("WebSocket closed")
        if os.environ.get("KITTY_WS_TRACE") == "1":
            preview = data[:120].decode("utf-8", errors="replace")
            self._log("operator_send", detail=preview)
        try:
            payload = data.decode("utf-8")
            future = asyncio.run_coroutine_threadsafe(self._ws.send(payload), self._loop)
        except UnicodeDecodeError:
            future = asyncio.run_coroutine_threadsafe(self._ws.send(data), self._loop)
        future.result(timeout=5.0)

    def recv(self, bufsize: int) -> bytes:
        try:
            data = self._recv_queue.get(timeout=self._timeout)
            if data is None:
                return b""
            return data[:bufsize] if len(data) > bufsize else data
        except queue.Empty:
            raise socket.timeout("recv timeout")

    def settimeout(self, timeout) -> None:
        self._timeout = float(timeout) if timeout else 30.0

    def close(self) -> None:
        self._closed = True
        self._log("operator_close", console=False)
        if websocket_open(self._ws):
            try:
                asyncio.run_coroutine_threadsafe(self._ws.close(), self._loop).result(timeout=2.0)
            except Exception:
                pass

    @property
    def open(self) -> bool:
        return not self._closed and websocket_open(self._ws)