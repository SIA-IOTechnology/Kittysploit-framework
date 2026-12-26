#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Local SOCKS5 listener bridged over WebSocket ~KS~ tunnel frames."""

from __future__ import annotations

import queue
import socket
import struct
import threading
import time
import uuid
from typing import Any, Callable, Optional

from lib.post.websocket.tunnel_protocol import (
    decode_tunnel_frame,
    encode_tunnel_frame,
    normalize_rid,
    parse_socks_control_line,
    socks_close_command,
    socks_open_command,
)


class WebSocketSocksBridge:
    """Bind a local SOCKS5 port; each CONNECT opens TCP on the implant via WebSocket."""

    def __init__(
        self,
        conn: Any,
        *,
        bind_host: str = "127.0.0.1",
        bind_port: int = 11080,
        send_lock: Optional[threading.Lock] = None,
    ):
        self._conn = conn
        self._bind_host = str(bind_host or "127.0.0.1").strip()
        self._bind_port = int(bind_port)
        self._send_lock = send_lock or threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._server_sock: Optional[socket.socket] = None

    @property
    def listen_addr(self) -> str:
        return f"{self._bind_host}:{self._bind_port}"

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        time.sleep(0.2)
        return bool(self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._stop.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)

    def _send_line(self, line: str) -> None:
        payload = line if line.endswith("\n") else line + "\n"
        with self._send_lock:
            self._conn.sendall(payload.encode("utf-8"))

    def _send_tunnel(self, rid: str, chunk: bytes) -> None:
        frame = encode_tunnel_frame(rid, chunk)
        with self._send_lock:
            self._conn.sendall(frame)

    def _recv_queue(self) -> queue.Queue:
        q = getattr(self._conn, "_recv_queue", None)
        if q is not None:
            return q
        raise RuntimeError("WebSocket connection has no inbound queue")

    def _take_control_line(self, rid: str, timeout: float = 25.0) -> Optional[dict]:
        rid = normalize_rid(rid)
        deadline = time.time() + max(1.0, timeout)
        q = self._recv_queue()
        while time.time() < deadline and not self._stop.is_set():
            try:
                data = q.get(timeout=0.25)
            except queue.Empty:
                continue
            if data is None:
                return {"kind": "fail", "rid": rid, "reason": "transport closed"}
            if isinstance(data, bytes):
                tunnel = decode_tunnel_frame(data)
                if tunnel:
                    other_rid, payload = tunnel
                    if other_rid == rid and payload:
                        q.put(data)
                    continue
                try:
                    text = data.decode("utf-8", errors="replace")
                except Exception:
                    continue
            else:
                text = str(data)
            for line in text.splitlines():
                parsed = parse_socks_control_line(line)
                if not parsed:
                    continue
                if normalize_rid(parsed.get("rid") or "") == rid:
                    return parsed
            q.put(data)
        return None

    def _take_tunnel_bytes(self, rid: str, *, max_wait: float = 0.5) -> bytes:
        rid = normalize_rid(rid)
        q = self._recv_queue()
        deadline = time.time() + max(0.05, max_wait)
        buf = bytearray()
        while time.time() < deadline and not self._stop.is_set():
            try:
                data = q.get(timeout=0.15)
            except queue.Empty:
                if buf:
                    break
                continue
            if data is None:
                break
            if not isinstance(data, bytes):
                data = str(data).encode("utf-8", errors="replace")
            tunnel = decode_tunnel_frame(data)
            if tunnel:
                got_rid, payload = tunnel
                if got_rid == rid:
                    buf.extend(payload)
                    break
                q.put(data)
                continue
            try:
                text = data.decode("utf-8", errors="replace")
            except Exception:
                continue
            if text.strip().startswith("SOCKS_"):
                q.put(data)
                break
        return bytes(buf)

    def _open_tunnel(self, rid: str, host: str, port: int) -> bool:
        self._send_line(socks_open_command(rid, host, port))
        reply = self._take_control_line(rid)
        if not reply:
            return False
        if reply.get("kind") == "fail":
            return False
        return reply.get("kind") == "open"

    def _close_tunnel(self, rid: str) -> None:
        try:
            self._send_line(socks_close_command(rid))
        except Exception:
            pass

    def _serve_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self._bind_host, self._bind_port))
            sock.listen(64)
        except OSError:
            return
        self._server_sock = sock
        sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                client_sock, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_socks_client,
                args=(client_sock,),
                daemon=True,
            ).start()

    def _handle_socks_client(self, client_sock: socket.socket) -> None:
        rid = uuid.uuid4().hex[:8]
        try:
            client_sock.settimeout(30)
            host, port = self._socks5_handshake(client_sock)
            if not host or port is None:
                return
            if not self._open_tunnel(rid, host, port):
                self._socks5_reply(client_sock, 0x05)
                return
            self._socks5_reply(client_sock, 0x00)
            self._relay_tcp_over_tunnel(client_sock, rid)
        except Exception:
            pass
        finally:
            self._close_tunnel(rid)
            try:
                client_sock.close()
            except OSError:
                pass

    def _relay_tcp_over_tunnel(self, client_sock: socket.socket, rid: str) -> None:
        client_sock.settimeout(0.5)
        stop = threading.Event()

        def pump_local() -> None:
            try:
                while not stop.is_set() and not self._stop.is_set():
                    try:
                        chunk = client_sock.recv(8192)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    self._send_tunnel(rid, chunk)
            except Exception:
                pass
            finally:
                try:
                    self._send_tunnel(rid, b"")
                except Exception:
                    pass

        pump = threading.Thread(target=pump_local, daemon=True)
        pump.start()
        try:
            while not self._stop.is_set():
                data = self._take_tunnel_bytes(rid, max_wait=1.0)
                if data:
                    client_sock.sendall(data)
                elif not pump.is_alive():
                    break
        finally:
            stop.set()
            pump.join(timeout=2)

    @staticmethod
    def _socks5_handshake(sock: socket.socket) -> tuple[Optional[str], Optional[int]]:
        greeting = sock.recv(2)
        if len(greeting) < 2 or greeting[0] != 0x05:
            return None, None
        nmethods = greeting[1]
        if nmethods:
            sock.recv(nmethods)
        sock.sendall(b"\x05\x00")
        header = sock.recv(4)
        if len(header) < 4 or header[0] != 0x05 or header[1] != 0x01:
            return None, None
        atyp = header[3]
        host = None
        if atyp == 0x01:
            raw = sock.recv(4)
            if len(raw) != 4:
                return None, None
            host = ".".join(str(b) for b in raw)
        elif atyp == 0x03:
            raw = sock.recv(1)
            if not raw:
                return None, None
            length = raw[0]
            domain = sock.recv(length)
            if len(domain) != length:
                return None, None
            host = domain.decode("utf-8", errors="replace")
        else:
            return None, None
        port_raw = sock.recv(2)
        if len(port_raw) != 2:
            return None, None
        port = struct.unpack("!H", port_raw)[0]
        return host, port

    @staticmethod
    def _socks5_reply(sock: socket.socket, rep: int) -> None:
        sock.sendall(b"\x05" + bytes([rep]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")