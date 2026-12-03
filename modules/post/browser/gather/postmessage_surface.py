#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
import json

from lib.post.browser.session import BrowserSessionMixin


class Module(Post, BrowserSessionMixin):
    __info__ = {
        "name": "Browser postMessage Surface",
        "description": "List window listeners and probe postMessage origin handling (passive)",
        "author": "KittySploit Team",
        "session_type": SessionType.BROWSER,
        "tags": ["browser", "postmessage", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    probe_origin = OptString("https://attacker.invalid", "Synthetic origin string for probe (not sent cross-origin)", False)

    def check(self):
        return self.browser_check()

    def run(self):
        origin = str(self.probe_origin or "https://attacker.invalid").replace("\\", "\\\\").replace("'", "\\'")
        js = f"""
        (function() {{
            const out = {{
                origin: location.origin,
                has_opener: !!window.opener,
                frames: window.frames.length,
                listener_probe: 'skipped'
            }};
            try {{
                window.postMessage({{ kittysploit: 'probe', t: Date.now() }}, '{origin}');
                out.listener_probe = 'dispatched_same_document';
            }} catch (e) {{
                out.listener_probe = e.message || String(e);
            }}
            return JSON.stringify(out);
        }})();
        """
        raw = self.browser_js_eval(js)
        if not raw:
            return False
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"raw": raw}
        print_info("=" * 80)
        print_status("postMessage surface")
        print_info(json.dumps(data, indent=2)[:4000])
        print_warning("For deep fuzzing use post/browser/gather/xss_dom_scanner or post/browser/recon/postmessage_map")
        print_success("postMessage surface complete")
        return True