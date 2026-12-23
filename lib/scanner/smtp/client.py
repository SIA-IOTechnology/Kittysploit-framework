#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP scanner client + mixin for auxiliary/scanner/exploit modules."""

from __future__ import annotations

import base64
import re
import socket
import ssl
from typing import Any, Dict, List, Optional

from lib.protocols.tcp.tcp_scanner_client import _get_opt


class SmtpScanner:
    """Stateful SMTP probe client (inherit or compose in modules)."""

    def __init__(self, host: str, port: int = 25, timeout: float = 8.0):
        self.host = str(host or "").strip()
        self.port = int(port)
        self.timeout = float(timeout)

    # --- low-level SMTP I/O (usable from exploits) ---

    def open_session(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        return sock

    @staticmethod
    def recv(sock: socket.socket) -> str:
        chunks: List[str] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data.decode("latin-1", errors="replace"))
            joined = "".join(chunks)
            lines = joined.replace("\r\n", "\n").split("\n")
            lines = [ln for ln in lines if ln]
            if lines and len(lines[-1]) >= 4 and lines[-1][3:4] == " ":
                break
            if len(joined) > 65536:
                break
        return "".join(chunks)

    @staticmethod
    def send(sock: socket.socket, line: str) -> None:
        sock.sendall((line + "\r\n").encode("ascii", errors="ignore"))

    @staticmethod
    def parse_ehlo_capabilities(ehlo_text: str) -> List[str]:
        caps: List[str] = []
        for line in ehlo_text.replace("\r\n", "\n").split("\n"):
            line = line.strip()
            if len(line) >= 4 and line[:3].isdigit() and line[3] in (" ", "-"):
                payload = line[4:].strip()
                if payload:
                    caps.append(payload)
        return caps

    @staticmethod
    def guess_mail_domain(host: str, banner: str = "") -> str:
        host = (host or "").strip().lower()
        banner_l = (banner or "").lower()
        match = re.search(r"@([a-z0-9.-]+\.[a-z]{2,})", banner_l)
        if match:
            return match.group(1)
        if host and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            return host
        return "localhost"

    def _maybe_starttls(
        self,
        sock: socket.socket,
        offered: bool,
        use_starttls: bool,
    ) -> socket.socket:
        if not use_starttls or not offered:
            return sock
        self.send(sock, "STARTTLS")
        tls_reply = self.recv(sock)
        if not tls_reply.startswith("220"):
            return sock
        ctx = ssl.create_default_context()
        return ctx.wrap_socket(sock, server_hostname=self.host)

    def probe_commands(self) -> Dict[str, object]:
        result: Dict[str, object] = {
            "detected": False,
            "banner": "",
            "capabilities": [],
            "error": "",
        }
        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            banner = self.recv(sock)
            result["banner"] = banner.strip()[:200]
            if not banner.startswith("220"):
                result["error"] = "not_smtp"
                return result
            result["detected"] = True
            self.send(sock, "EHLO kittysploit.local")
            ehlo = self.recv(sock)
            result["capabilities"] = self.parse_ehlo_capabilities(ehlo)[:40]
            self.send(sock, "QUIT")
            try:
                self.recv(sock)
            except Exception:
                pass
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def probe_open_relay(
        self,
        mail_from: str = "relaytest@example.com",
        rcpt_to: str = "relaytest@example.org",
    ) -> Dict[str, object]:
        result: Dict[str, object] = {
            "vulnerable": False,
            "detected": False,
            "mail_from_code": "",
            "rcpt_to_code": "",
            "error": "",
        }
        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            banner = self.recv(sock)
            if not banner.startswith("220"):
                result["error"] = "not_smtp"
                return result
            result["detected"] = True
            self.send(sock, "HELO kittysploit.local")
            self.recv(sock)
            self.send(sock, f"MAIL FROM:<{mail_from}>")
            mail_resp = self.recv(sock)
            result["mail_from_code"] = mail_resp[:3]
            if not mail_resp.startswith("250"):
                result["error"] = f"mail_from_rejected:{mail_resp.strip()[:80]}"
                self.send(sock, "QUIT")
                return result
            self.send(sock, f"RCPT TO:<{rcpt_to}>")
            rcpt_resp = self.recv(sock)
            result["rcpt_to_code"] = rcpt_resp[:3]
            if rcpt_resp.startswith("250"):
                result["vulnerable"] = True
            self.send(sock, "RSET")
            try:
                self.recv(sock)
                self.send(sock, "QUIT")
            except Exception:
                pass
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def probe_opensmtpd_cve_2020_7247(
        self,
        token: str = "kittysploit",
        helo_name: str = "kittysploit.local",
    ) -> Dict[str, object]:
        result: Dict[str, object] = {
            "vulnerable": False,
            "detected": False,
            "banner": "",
            "mail_response": "",
            "error": "",
        }
        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            banner = self.recv(sock)
            result["banner"] = banner.strip()[:200]
            if not banner.startswith("220"):
                result["error"] = "not_smtp"
                return result
            result["detected"] = True
            self.send(sock, f"HELO {helo_name}")
            helo = self.recv(sock)
            if "250" not in helo:
                result["error"] = f"helo_rejected:{helo.strip()[:80]}"
                return result
            self.send(sock, f"MAIL FROM:<;echo {token};>")
            mail = self.recv(sock)
            result["mail_response"] = mail.strip()[:200]
            first = (mail.splitlines() or [""])[0]
            if "250" in first and "ok" in mail.lower():
                result["vulnerable"] = True
            self.send(sock, "QUIT")
            try:
                self.recv(sock)
            except Exception:
                pass
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def probe_capabilities(self, use_starttls: bool = False) -> Dict[str, object]:
        result: Dict[str, object] = {
            "detected": False,
            "banner": "",
            "capabilities": [],
            "auth_methods": [],
            "starttls_offered": False,
            "vrfy_offered": False,
            "expn_offered": False,
            "error": "",
        }
        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            banner = self.recv(sock)
            result["banner"] = banner.strip()[:240]
            if not banner.startswith("220"):
                result["error"] = "not_smtp"
                return result
            result["detected"] = True
            self.send(sock, "EHLO kittysploit.local")
            ehlo = self.recv(sock)
            caps = self.parse_ehlo_capabilities(ehlo)
            result["capabilities"] = caps[:50]
            upper_caps = " ".join(caps).upper()
            result["starttls_offered"] = "STARTTLS" in upper_caps
            result["vrfy_offered"] = bool(re.search(r"\bVRFY\b", upper_caps))
            result["expn_offered"] = bool(re.search(r"\bEXPN\b", upper_caps))
            auth_methods: List[str] = []
            for cap in caps:
                if cap.upper().startswith("AUTH"):
                    parts = cap.split()
                    auth_methods.extend(parts[1:] if len(parts) > 1 else ["AUTH"])
            result["auth_methods"] = sorted(set(auth_methods))

            if use_starttls and result["starttls_offered"]:
                sock = self._maybe_starttls(sock, True, True)
                self.send(sock, "EHLO kittysploit.local")
                ehlo2 = self.recv(sock)
                caps2 = self.parse_ehlo_capabilities(ehlo2)
                result["capabilities"] = caps2[:50]
                auth_methods = []
                for cap in caps2:
                    if cap.upper().startswith("AUTH"):
                        auth_methods.extend(cap.split()[1:])
                result["auth_methods"] = sorted(set(auth_methods))

            self.send(sock, "QUIT")
            try:
                self.recv(sock)
            except Exception:
                pass
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def probe_vrfy(self, username: str, use_starttls: bool = False) -> Dict[str, object]:
        result: Dict[str, object] = {
            "detected": False,
            "username": username,
            "exists": False,
            "response": "",
            "error": "",
        }
        caps = self.probe_capabilities(use_starttls=use_starttls)
        if not caps.get("detected"):
            result["error"] = caps.get("error") or "not_smtp"
            return result
        if not caps.get("vrfy_offered"):
            result["error"] = "vrfy_not_advertised"
            return result

        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            self.recv(sock)
            self.send(sock, "EHLO kittysploit.local")
            self.recv(sock)
            sock = self._maybe_starttls(sock, bool(caps.get("starttls_offered")), use_starttls)
            if use_starttls and bool(caps.get("starttls_offered")):
                self.send(sock, "EHLO kittysploit.local")
                self.recv(sock)
            self.send(sock, f"VRFY {username}")
            resp = self.recv(sock)
            result["detected"] = True
            result["response"] = resp.strip()[:240]
            code = (resp.splitlines() or [""])[0][:3]
            if code in ("250", "252"):
                result["exists"] = True
            self.send(sock, "QUIT")
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def try_auth_login(
        self,
        username: str,
        password: str,
        use_starttls: bool = True,
    ) -> Dict[str, object]:
        result: Dict[str, object] = {
            "success": False,
            "detected": False,
            "error": "",
            "response": "",
        }
        caps = self.probe_capabilities(use_starttls=False)
        if not caps.get("detected"):
            result["error"] = caps.get("error") or "not_smtp"
            return result
        auth_methods = [str(x).upper() for x in (caps.get("auth_methods") or [])]
        if "LOGIN" not in auth_methods and "PLAIN" not in auth_methods and auth_methods:
            result["error"] = f"login_not_offered:{','.join(auth_methods)}"
            return result

        sock: Optional[socket.socket] = None
        try:
            sock = self.open_session()
            self.recv(sock)
            self.send(sock, "EHLO kittysploit.local")
            self.recv(sock)
            sock = self._maybe_starttls(
                sock,
                bool(caps.get("starttls_offered")),
                bool(use_starttls) and bool(caps.get("starttls_offered")),
            )
            if use_starttls and caps.get("starttls_offered"):
                self.send(sock, "EHLO kittysploit.local")
                ehlo_tls = self.recv(sock)
                auth_methods = []
                for cap in self.parse_ehlo_capabilities(ehlo_tls):
                    if cap.upper().startswith("AUTH"):
                        auth_methods.extend(cap.split()[1:])
                auth_methods = [x.upper() for x in auth_methods]

            result["detected"] = True
            if "LOGIN" in auth_methods or not auth_methods:
                self.send(sock, "AUTH LOGIN")
                step1 = self.recv(sock)
                if not step1.startswith("334"):
                    result["error"] = f"auth_login_rejected:{step1.strip()[:80]}"
                    return result
                self.send(sock, base64.b64encode(username.encode("utf-8")).decode("ascii"))
                step2 = self.recv(sock)
                if not step2.startswith("334"):
                    result["error"] = f"auth_user_rejected:{step2.strip()[:80]}"
                    return result
                self.send(sock, base64.b64encode(password.encode("utf-8")).decode("ascii"))
                final = self.recv(sock)
                result["response"] = final.strip()[:200]
                if final.startswith("235"):
                    result["success"] = True
                else:
                    result["error"] = f"auth_failed:{final.strip()[:80]}"
                self.send(sock, "QUIT")
                return result

            if "PLAIN" in auth_methods:
                cred = base64.b64encode(f"\0{username}\0{password}".encode("utf-8")).decode("ascii")
                self.send(sock, f"AUTH PLAIN {cred}")
                final = self.recv(sock)
                result["response"] = final.strip()[:200]
                if final.startswith("235"):
                    result["success"] = True
                else:
                    result["error"] = f"auth_failed:{final.strip()[:80]}"
                self.send(sock, "QUIT")
                return result

            result["error"] = "no_supported_auth"
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def probe_rcpt_user(
        self,
        local_part: str,
        domain: str,
        use_starttls: bool = False,
        mail_from: str = "probe@example.com",
    ) -> Dict[str, object]:
        result: Dict[str, object] = {
            "address": f"{local_part}@{domain}",
            "likely_valid": False,
            "greylisted": False,
            "response": "",
            "code": "",
            "error": "",
        }
        if not domain or not local_part:
            result["error"] = "missing_address_parts"
            return result

        sock: Optional[socket.socket] = None
        try:
            caps = self.probe_capabilities(use_starttls=False)
            sock = self.open_session()
            banner = self.recv(sock)
            if not banner.startswith("220"):
                result["error"] = "not_smtp"
                return result
            self.send(sock, "EHLO kittysploit.local")
            self.recv(sock)
            sock = self._maybe_starttls(sock, bool(caps.get("starttls_offered")), use_starttls)
            if use_starttls and caps.get("starttls_offered"):
                self.send(sock, "EHLO kittysploit.local")
                self.recv(sock)

            self.send(sock, f"MAIL FROM:<{mail_from}>")
            mail_resp = self.recv(sock)
            if not mail_resp.startswith("250"):
                result["error"] = f"mail_from_rejected:{mail_resp.strip()[:80]}"
                return result

            rcpt = f"{local_part}@{domain}".lower()
            self.send(sock, f"RCPT TO:<{rcpt}>")
            rcpt_resp = self.recv(sock)
            result["response"] = rcpt_resp.strip()[:240]
            code = (rcpt_resp.splitlines() or [""])[0][:3]
            result["code"] = code
            if code in ("250", "251"):
                result["likely_valid"] = True
            elif code in ("452", "451"):
                result["greylisted"] = True
            self.send(sock, "RSET")
            try:
                self.recv(sock)
                self.send(sock, "QUIT")
            except Exception:
                pass
            return result
        except Exception as exc:
            result["error"] = str(exc)[:200]
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


class SmtpScannerMixin:
    """
    Mixin for Kittysploit modules: ``class Module(Auxiliary, Tcp_scanner_client, SmtpScannerMixin)``.

    Resolves host/port/timeout from module options (target, port, timeout or rhost).
    """

    def smtp_host(self) -> str:
        if hasattr(self, "_host"):
            host = self._host()
            if host:
                return host
        for name in ("target", "rhost"):
            raw = _get_opt(self, name)
            if raw:
                return str(raw).split(":")[0].strip()
        return ""

    def smtp_port(self) -> int:
        if hasattr(self, "_port"):
            return int(self._port())
        return int(_get_opt(self, "port") or 25)

    def smtp_timeout(self) -> float:
        if hasattr(self, "_timeout"):
            return float(self._timeout())
        return float(_get_opt(self, "timeout") or 8)

    def smtp_scanner(self, host: str = "", port: int = 0, timeout: float = 0) -> SmtpScanner:
        return SmtpScanner(
            host or self.smtp_host(),
            port or self.smtp_port(),
            timeout or self.smtp_timeout(),
        )