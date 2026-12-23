#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP open-relay and capability probes — delegates to :class:`SmtpScanner`."""

from __future__ import annotations

from typing import Dict

from lib.scanner.smtp.client import SmtpScanner, SmtpScannerMixin


def probe_smtp_commands(host: str, port: int = 25, timeout: float = 5.0) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).probe_commands()


def probe_smtp_open_relay(
    host: str,
    port: int = 25,
    timeout: float = 8.0,
    mail_from: str = "relaytest@example.com",
    rcpt_to: str = "relaytest@example.org",
) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).probe_open_relay(mail_from, rcpt_to)


def probe_opensmtpd_cve_2020_7247(
    host: str,
    port: int = 25,
    timeout: float = 5.0,
    token: str = "kittysploit",
    helo_name: str = "kittysploit.local",
) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).probe_opensmtpd_cve_2020_7247(token, helo_name)


def smtp_session(host: str, port: int, timeout: float):
    return SmtpScanner(host, port, timeout).open_session()


recv_smtp = SmtpScanner.recv
send_smtp = SmtpScanner.send

__all__ = [
    "SmtpScanner",
    "SmtpScannerMixin",
    "probe_smtp_commands",
    "probe_smtp_open_relay",
    "probe_opensmtpd_cve_2020_7247",
    "smtp_session",
    "recv_smtp",
    "send_smtp",
]