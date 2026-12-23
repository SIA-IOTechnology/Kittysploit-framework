#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP AUTH / EHLO helpers — delegates to :class:`SmtpScanner`."""

from __future__ import annotations

from typing import Dict

from lib.scanner.smtp.client import SmtpScanner


def probe_smtp_capabilities(
    host: str,
    port: int = 25,
    timeout: float = 8.0,
    use_starttls: bool = False,
) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).probe_capabilities(use_starttls=use_starttls)


def probe_smtp_vrfy(
    host: str,
    port: int = 25,
    username: str = "postmaster",
    timeout: float = 8.0,
    use_starttls: bool = False,
) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).probe_vrfy(username, use_starttls=use_starttls)


def try_smtp_auth_login(
    host: str,
    port: int,
    username: str,
    password: str,
    timeout: float = 12.0,
    use_starttls: bool = True,
) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).try_auth_login(
        username, password, use_starttls=use_starttls
    )