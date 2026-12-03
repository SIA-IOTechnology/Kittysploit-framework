#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Browser hook HTTP server — same service as the ``browser_server`` shortcut command.
"""

from kittysploit import *
from lib.post.browser.server_bootstrap import start_browser_server, stop_browser_server


class Module(Listener):
    __info__ = {
        "name": "Browser Hook HTTP Server",
        "description": (
            "KittyBrowser hook server: serves inject.js / admin UI and polls browser agents. "
            "Start with ``use listeners/browser/browser_server`` or ``browser_server start``."
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.BROWSER,
        "protocol": "http",
        "references": ["https://kittysploit.com/"],
    }

    lhost = OptString("0.0.0.0", "HTTP bind address", True)
    lport = OptPort(8080, "HTTP port", True)
    request_timeout = OptInteger(30, "Per-request timeout (seconds)", False)
    obfuscation_level = OptChoice(
        "",
        "JavaScript obfuscation level",
        False,
        choices=["", "simple", "medium", "heavy"],
    )

    def run(self):
        host = str(self.lhost or "0.0.0.0").strip()
        port = int(self.lport or 8080)
        level = str(self.obfuscation_level or "").strip()
        obfuscate = bool(level)
        framework = getattr(self, "framework", None)
        if not framework:
            print_error("Framework not available")
            return False

        ok = start_browser_server(
            framework,
            host=host,
            port=port,
            timeout=int(self.request_timeout or 30),
            obfuscate_js=obfuscate,
            obfuscation_level=level or "simple",
        )
        return ok

    def shutdown(self):
        framework = getattr(self, "framework", None)
        if framework:
            stop_browser_server(framework)