#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Local SOCKS5 listener bridged over QUIC auxiliary streams (implant TCP connect)."""

from __future__ import annotations

import asyncio
import socket
import struct
import threading
import time
import uuid
from typing import Callable, Optional

from lib.protocols.quic.session_client import QuicSessionClient


class QuicSocksBridge:
    """Bind a local SOCKS5 port; each CONNECT opens a QUIC stream relay on the implant."""

    def __init__(self, client: QuicSessionClient, *, bind_host: str = "127.0.0.1", bind_port: int = 1080):
        self._client = client
        self._bind_host = bind_host
        self._bind_port = int(bind_port)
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
        return bool(self._thread.is_alive())

    def stop(self) -> None:
        self._stop.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)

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
        try:
            client_sock.settimeout(30)
            host, port = self._socks5_handshake(client_sock)
            if not host:
                client_sock.close()
                return
            rid = uuid.uuid4().hex[:12]
            stream_id = self._open_quic_relay(rid, host, port)
            if stream_id is None:
                self._socks5_reply(client_sock, 0x05)
                client_sock.close()
                return
            self._socks5_reply(client_sock, 0x00)
            self._relay_tcp_over_stream(client_sock, stream_id)
        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _open_quic_relay(self, rid: str, host: str, port: int) -> Optional[int]:
        proto = self._client.protocol
        if not proto.send_command(f"~socks~|open|{rid}|{host}|{int(port)}"):
            return None
        deadline = time.time() + 25.0
        while time.time() < deadline and not self._stop.is_set():
            time.sleep(0.15)
            out = proto.get_output()
            if not out:
                continue
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("SOCKS_FAIL|") and line.split("|", 2)[1] == rid:
                    return None
                if line.startswith("SOCKS_OPEN|"):
                    parts = line.split("|")
                    if len(parts) >= 3 and parts[1] == rid:
                        try:
                            return int(parts[2])
                        except ValueError:
                            return None
        return None

    def _relay_tcp_over_stream(self, client_sock: socket.socket, stream_id: int) -> None:
        proto = self._client.protocol
        client_sock.settimeout(0.5)

        def _pump_local_to_quic() -> None:
            try:
                while not self._stop.is_set():
                    try:
                        chunk = client_sock.recv(8192)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    future = asyncio.run_coroutine_threadsafe(
                        self._async_send_stream(proto, stream_id, chunk, end=False),
                        self._client._loop,
                    )
                    future.result(timeout=5.0)
            except Exception:
                pass
            finally:
                try:
                    asyncio.run_coroutine_threadsafe(
                        self._async_send_stream(proto, stream_id, b"", end=True),
                        self._client._loop,
                    ).result(timeout=3.0)
                except Exception:
                    pass

        pump = threading.Thread(target=_pump_local_to_quic, daemon=True)
        pump.start()
        try:
            while not self._stop.is_set():
                data = proto.take_stream_bytes(stream_id, max_bytes=8192)
                if data:
                    client_sock.sendall(data)
                else:
                    time.sleep(0.05)
                if proto.stream_ended(stream_id):
                    break
        finally:
            pump.join(timeout=2)

    @staticmethod
    async def _async_send_stream(proto, stream_id: int, data: bytes, *, end: bool) -> None:
        proto.send_stream_bytes(stream_id, data, end_stream=end)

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