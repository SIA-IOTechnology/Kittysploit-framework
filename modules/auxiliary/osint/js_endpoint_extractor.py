from kittysploit import *
import json
import re
from urllib.parse import urljoin, urlparse
from lib.protocols.http.http_client import Http_client
from lib.osint.js_secrets import extract_secret_hints


class Module(Auxiliary, Http_client):
    __info__ = {
        "name": "JS Endpoint Extractor",
        "author": ["KittySploit Team"],
        "description": "Extract JS files and discover API endpoints/domains/keys from public client-side code.",
        "tags": ["osint", "passive", "web", "javascript"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["endpoints", "tech_hints", "risk_signals", "params"],
            "chain": {
                "produces_capabilities": ["graphql_endpoint"],
                "suggested_followups": [
                    "auxiliary/osint/js_sourcemap_analyzer",
                    "auxiliary/scanner/http/graphql_abuse",
                    "auxiliary/scanner/http/api_fuzzer",
                ],
            },
        },
    }

    target = OptString("", "Target URL or domain", required=True)
    output_file = OptString("", "Optional JSON output file", required=False)

    ENDPOINT_RX = re.compile(r"""(?:"|')((?:https?:\/\/[^\s"'<>]+)|(?:\/(?:api|v1|v2|graphql|rest)[^"']*))(?:"|')""", re.IGNORECASE)
    DOMAIN_RX = re.compile(r"""(?:"|')([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:"|')""", re.IGNORECASE)
    KEY_RX = re.compile(r"""(?i)(api[_-]?key|token|secret|client[_-]?secret)\s*[:=]\s*["']([^"']{8,})["']""")
    NOISE_ENDPOINT_EXT = (
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
        ".css", ".woff", ".woff2", ".ttf", ".map", ".pdf", ".mp4",
        ".mp3", ".avi", ".mov", ".zip", ".tar", ".gz",
    )
    NOISE_DOMAIN_MARKERS = (
        "googletagmanager.com", "google-analytics.com", "doubleclick.net",
        "gstatic.com", "cloudflare.com", "cdn.", "fonts.googleapis.com",
        "fonts.gstatic.com", "facebook.net", "intercom.io", "hotjar.com",
        "sentry.io", "segment.io", "stripe.com", "paypal.com",
    )
    NOISE_ENDPOINT_MARKERS = (
        "/_next/static/", "/static/chunks/", "/webpack/", "node_modules",
        ".chunk.js", "/gtag/", "/gtm.js", "/analytics", "/telemetry",
        "/mixpanel", "recaptcha", "/cdn-cgi/", "/favicon",
    )
    STRONG_KEY_NAMES = frozenset({"bearer", "api_key", "client_secret", "secret_key", "token"})

    def _to_int(self, value, default_value):
        try:
            return max(1, int(str(value).strip()))
        except Exception:
            return default_value

    def _normalize_base_url(self, value):
        v = str(value).strip()
        if not v:
            return None
        if not v.startswith(("http://", "https://")):
            v = "https://" + v
        return v

    def _normalize_endpoint(self, endpoint, base_url):
        e = (endpoint or "").strip()
        if not e:
            return None
        if e.startswith("//"):
            e = "https:" + e
        if e.startswith("/"):
            e = urljoin(base_url, e)
        if not e.startswith(("http://", "https://")):
            return None

        low = e.lower()
        if "javascript:" in low or "data:" in low:
            return None
        if any(low.endswith(ext) for ext in self.NOISE_ENDPOINT_EXT):
            return None
        return e

    def _is_interesting_endpoint(self, endpoint):
        e = endpoint.lower()
        keywords = (
            "/api", "/graphql", "/v1", "/v2", "/auth", "/login",
            "/admin", "/token", "/oauth", "/user", "/account",
            "/internal", "/private",
        )
        return any(k in e for k in keywords)

    def _is_noise_domain(self, domain):
        d = (domain or "").lower()
        return any(m in d for m in self.NOISE_DOMAIN_MARKERS)

    def _is_noise_endpoint(self, endpoint):
        low = (endpoint or "").lower()
        if any(m in low for m in self.NOISE_ENDPOINT_MARKERS):
            return True
        if low.endswith((".png", ".jpg", ".svg", ".woff", ".woff2", ".css", ".map")):
            return True
        return False

    def _strong_key_hints(self, hints):
        strong = []
        for row in hints or []:
            if not isinstance(row, dict):
                continue
            name = str(row.get("name") or "").lower()
            value = str(row.get("value") or "")
            if name in self.STRONG_KEY_NAMES:
                strong.append(row)
                continue
            if value.startswith(("eyJ", "AKIA", "sk_live_", "ghp_")):
                strong.append(row)
        return strong

    def _fetch(self, url, timeout_seconds):
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return None, "", url
        scheme = (parsed.scheme or "https").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        # Temporarily map URL into Http_client option model.
        old_target = self.target
        old_port = getattr(self, "port", 443)
        old_ssl = getattr(self, "ssl", True)
        try:
            self.target = host
            self.port = int(port)
            self.ssl = (scheme == "https")
            r = self.http_request(
                method="GET",
                path=path,
                allow_redirects=True,
                timeout=timeout_seconds,
            )
            return r.status_code, r.text or "", r.url
        except Exception:
            return None, "", url
        finally:
            self.target = old_target
            self.port = old_port
            self.ssl = old_ssl

    def _extract_js_urls(self, html, base_url):
        urls = set()
        for m in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html, flags=re.IGNORECASE):
            abs_url = urljoin(base_url, m.strip())
            if abs_url.startswith(("http://", "https://")):
                urls.add(abs_url)
        return sorted(urls)

    def run(self):
        base_url = self._normalize_base_url(self.target)
        if not base_url:
            print_error("target is required")
            return {"error": "target is required"}

        timeout_seconds = 10
        max_js = 20
        print_info(f"Extracting JS endpoints from {base_url}")

        status, html, final_url = self._fetch(base_url, timeout_seconds)
        if status is None or not html:
            print_error("Could not fetch target page")
            return {"error": "fetch_failed", "target": base_url}

        js_urls = self._extract_js_urls(html, final_url)[:max_js]
        print_info(f"JS files discovered: {len(js_urls)}")

        endpoints = set()
        domains = set()
        keys = []
        js_scanned = []

        for js in js_urls:
            st, body, fetched = self._fetch(js, timeout_seconds)
            if st is None or not body:
                continue
            js_scanned.append({"url": fetched, "status": st, "size": len(body)})

            for e in self.ENDPOINT_RX.findall(body):
                normalized = self._normalize_endpoint(e, final_url)
                if not normalized or self._is_noise_endpoint(normalized):
                    continue
                endpoints.add(normalized)

            for d in self.DOMAIN_RX.findall(body):
                if d and "." in d:
                    domains.add(d.lower())

            for hint in extract_secret_hints(body, fetched):
                keys.append(hint)

        # Keep external domains only (exclude target host).
        target_host = urlparse(final_url).hostname or ""
        external_domains = sorted(
            d for d in domains
            if d != target_host
            and not d.endswith("." + target_host)
            and not self._is_noise_domain(d)
        )

        all_endpoints = sorted(endpoints)
        interesting_endpoints = [e for e in all_endpoints if self._is_interesting_endpoint(e)]
        # Reduce noise: prefer semantically interesting endpoints first.
        if interesting_endpoints:
            selected_endpoints = interesting_endpoints[:80]
        else:
            selected_endpoints = all_endpoints[:40]

        strong_keys = self._strong_key_hints(keys)

        findings = {
            "endpoints": selected_endpoints,
            "external_domains": external_domains[:60],
            "key_hints": strong_keys[:40],
            "key_hints_raw_count": len(keys),
        }

        risk_score = 0
        signals = []
        if len(interesting_endpoints) >= 12:
            risk_score += 1
            signals.append("many_interesting_api_endpoints")
        if len(findings["external_domains"]) >= 15:
            risk_score += 1
            signals.append("many_external_third_party_domains")
        if strong_keys:
            risk_score += min(3, 1 + len(strong_keys) // 2)
            signals.append("strong_secret_literals_in_js")

        risk_level = "LOW" if risk_score <= 2 else ("MEDIUM" if risk_score <= 4 else "HIGH")

        data = {
            "target": final_url,
            "js_files": js_scanned,
            "count_js": len(js_scanned),
            "count_endpoints": len(findings["endpoints"]),
            "count_endpoints_interesting": len(interesting_endpoints),
            "count_external_domains": len(findings["external_domains"]),
            "count_key_hints": len(findings["key_hints"]),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "signals": signals,
            "findings": findings,
        }

        print_success(
            f"JS scan done: js={data['count_js']} endpoints={data['count_endpoints']} "
            f"(interesting={data['count_endpoints_interesting']}) "
            f"external_domains={data['count_external_domains']} key_hints={data['count_key_hints']}"
        )
        print_info(f"Risk: {risk_level} ({risk_score})")

        if findings.get("key_hints"):
            print_info("-" * 72)
            print_warning(f"Credential literals ({len(findings['key_hints'])} match(es))")
            rows = [
                [
                    str(row.get("name") or "secret"),
                    (str(row.get("value") or "")[:160] + "…") if len(str(row.get("value") or "")) > 160 else str(row.get("value") or ""),
                    str(row.get("source") or "")[:80],
                ]
                for row in findings["key_hints"][:20]
                if isinstance(row, dict)
            ]
            if rows:
                print_table(["Name", "Value", "Source"], rows)
            else:
                print_info("No credential-like literals after i18n/noise filtering")

        interesting = [e for e in findings.get("endpoints", []) if self._is_interesting_endpoint(e)]
        if interesting:
            print_info("-" * 72)
            print_status(f"Interesting API endpoints ({min(len(interesting), 15)} shown)")
            for ep in interesting[:15]:
                print_info(f"  {ep}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as e:
                print_error(f"Failed to save output: {e}")
        self.vulnerability_info = {
            "reason": (
                f"JS intel: {data['count_js']} files, {data['count_endpoints']} endpoints, "
                f"{data['count_key_hints']} secret hints"
            ),
            "findings": findings,
            "js_files": js_scanned,
        }
        return data

    def get_graph_nodes(self, data):
        if not isinstance(data, dict) or "error" in data:
            return [], []
        target = data.get("target", self.target)
        nodes, edges = [], []
        endpoints = [
            e for e in data.get("findings", {}).get("endpoints", [])
            if self._is_interesting_endpoint(e) and not self._is_noise_endpoint(e)
        ]
        for i, e in enumerate(endpoints[:10]):
            nid = f"api_{i}_{target}"
            nodes.append({
                "id": nid,
                "label": e[:60],
                "group": "endpoint",
                "confidence": 55,
                "icon": "🧩",
            })
            edges.append({"from": target, "to": nid, "label": "endpoint"})
        for i, row in enumerate(data.get("findings", {}).get("key_hints", [])[:8]):
            nid = f"jskey_{i}_{target}"
            name = row.get("name") if isinstance(row, dict) else "secret"
            nodes.append({
                "id": nid,
                "label": f"JS {name}",
                "group": "secret",
                "severity": "medium",
                "confidence": 72,
                "icon": "🔑",
            })
            edges.append({"from": target, "to": nid, "label": "js_secret_hint"})
        ext_limit = 6
        for i, d in enumerate(data.get("findings", {}).get("external_domains", [])[:ext_limit]):
            if self._is_noise_domain(d):
                continue
            nid = f"extdom_{i}_{target}"
            nodes.append({"id": nid, "label": d, "group": "domain", "icon": "🌍"})
            edges.append({"from": target, "to": nid, "label": "external"})
        return nodes, edges
