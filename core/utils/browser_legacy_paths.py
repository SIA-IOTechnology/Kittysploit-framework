#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Legacy browser module paths -> ``post/browser/*`` (no meta module import)."""

from __future__ import annotations

LEGACY_PREFIX_REWRITES = (
    ("browser_auxiliary/", "post/browser/gather/"),
    ("browser_exploits/", "post/browser/exploit/"),
    ("post/browser/auxiliary/misc/", "post/browser/gather/"),
    ("post/browser/auxiliary/gather/", "post/browser/gather/"),
    ("post/browser/auxiliary/recon/", "post/browser/recon/"),
    ("post/browser/auxiliary/persistence/", "post/browser/persistence/"),
    ("post/browser/auxiliary/phishing/", "post/browser/phishing/"),
    ("post/browser/auxiliary/csrf/", "post/browser/csrf/"),
)

MANAGE_FROM_MISC = frozenset(
    {
        "execute_js",
        "alert",
        "play_sound",
        "redirect",
        "notification_spam",
        "nosleep",
        "keylogger",
        "password_harvest",
        "clipboard_monitor",
        "disable_devtools",
        "fake_captcha_permissions",
        "browser_in_browser",
        "service_worker_register",
        "formjack_persist",
    }
)


def path_redirect(module_path: str) -> str:
    p = str(module_path or "").strip().strip("/")
    if p.startswith("post/browser/auxiliary/misc/"):
        name = p.rsplit("/", 1)[-1]
        if name in MANAGE_FROM_MISC:
            return f"post/browser/manage/{name}"
        return f"post/browser/gather/{name}"

    for old, new in LEGACY_PREFIX_REWRITES:
        if p.startswith(old):
            return new + p[len(old) :]
        if p == old.rstrip("/"):
            return new.rstrip("/")

    if p.startswith("post/browser/gather/"):
        rest = p[len("post/browser/gather/") :]
        base = rest.split("/")[0] if "/" in rest else rest
        if base in MANAGE_FROM_MISC:
            return f"post/browser/manage/{base}"

    if p.startswith("browser_auxiliary/"):
        return "post/browser/gather/" + p[len("browser_auxiliary/") :]

    return p