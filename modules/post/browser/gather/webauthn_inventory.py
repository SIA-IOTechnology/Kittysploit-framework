#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
import json

from lib.post.browser.session import BrowserSessionMixin


class Module(Post, BrowserSessionMixin):
    __info__ = {
        "name": "Browser WebAuthn Inventory",
        "description": "Probe WebAuthn / passkey API availability (no credential creation)",
        "author": "KittySploit Team",
        "session_type": SessionType.BROWSER,
        "tags": ["browser", "webauthn", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["risk_signals"],
            "chain": {"related_modules": ["post/browser/gather/webauthn_probe"]},
        },
    }

    def check(self):
        return self.browser_check()

    def run(self):
        js = """
        (function() {
            const out = {
                supported: !!window.PublicKeyCredential,
                secure_context: window.isSecureContext === true,
                origin: location.origin
            };
            if (!out.supported) return JSON.stringify(out);
            const tasks = [];
            if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
                tasks.push(PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
                    .then(function(v) { out.platform_authenticator = !!v; }));
            }
            if (typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
                tasks.push(PublicKeyCredential.isConditionalMediationAvailable()
                    .then(function(v) { out.conditional_mediation = !!v; }));
            }
            return Promise.all(tasks).then(function() {
                out.create = typeof navigator.credentials.create === 'function';
                out.get = typeof navigator.credentials.get === 'function';
                return JSON.stringify(out);
            });
        })();
        """
        raw = self.browser_js_eval(js, timeout=18.0)
        if not raw:
            return False
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"raw": raw}
        print_info("=" * 80)
        print_status("WebAuthn inventory")
        print_info(json.dumps(data, indent=2)[:4000])
        print_success("WebAuthn inventory complete")
        return True