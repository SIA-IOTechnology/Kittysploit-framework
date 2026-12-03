#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
import json

from lib.post.browser.session import BrowserSessionMixin


class Module(Post, BrowserSessionMixin):
    __info__ = {
        "name": "Browser Service Worker Audit",
        "description": "List service worker registrations, scopes, and script URLs",
        "author": "KittySploit Team",
        "session_type": SessionType.BROWSER,
        "tags": ["browser", "service-worker", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {"related_modules": ["post/browser/manage/service_worker_register"]},
        },
    }

    def check(self):
        return self.browser_check()

    def run(self):
        js = """
        (function() {
            if (!('serviceWorker' in navigator)) {
                return JSON.stringify({ supported: false });
            }
            return navigator.serviceWorker.getRegistrations().then(function(regs) {
                const rows = regs.map(function(reg) {
                    const script =
                        (reg.active && reg.active.scriptURL) ||
                        (reg.installing && reg.installing.scriptURL) ||
                        (reg.waiting && reg.waiting.scriptURL) || '';
                    return { scope: reg.scope, scriptURL: script, state: reg.active ? 'active' : 'pending' };
                });
                return JSON.stringify({ supported: true, count: rows.length, registrations: rows });
            });
        })();
        """
        raw = self.browser_js_eval(js, timeout=20.0)
        if not raw:
            return False
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            print_info(str(raw))
            return True
        print_info("=" * 80)
        print_status(f"Service workers: {data.get('count', 0)}")
        for row in (data.get("registrations") or [])[:20]:
            print_info(f"  scope={row.get('scope')} script={row.get('scriptURL')}")
        print_success("Service worker audit complete")
        return True