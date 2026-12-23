#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP RCPT TO helpers — delegates to :class:`SmtpScanner`."""

from __future__ import annotations

from typing import Dict

from lib.scanner.smtp.client import SmtpScanner


def guess_mail_domain(host: str, banner: str = "") -> str:
    return SmtpScanner.guess_mail_domain(host, banner)


def probe_smtp_rcpt_user(
    host: str,
    port: int,
    local_part: str,
    domain: str,
    timeout: float = 10.0,
    use_starttls: bool = False,
    mail_from: str = "probe@example.com",
) -> Dict[str, object]:
    return SmtpScanner(host, port, timeout).probe_rcpt_user(
        local_part,
        domain,
        use_starttls=use_starttls,
        mail_from=mail_from,
    )