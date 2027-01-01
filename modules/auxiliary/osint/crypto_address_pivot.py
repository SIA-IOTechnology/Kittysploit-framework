from kittysploit import *
import json
import re

from lib.protocols.http.http_client import Http_client


class Module(Auxiliary, Http_client):
    __info__ = {
        "name": "Crypto Address Pivot",
        "author": ["KittySploit Team"],
        "description": (
            "Extract cryptocurrency addresses from OSINT text/artifacts and enrich "
            "via public blockchain APIs (Blockchair for Bitcoin and Ethereum, a public "
            "Nano node for Nano). Passive — no wallet interaction."
        ),
        "tags": ["osint", "passive", "crypto", "le"],
    }

    target = OptString("", "Search term, domain, or raw text seed", required=True)
    source_file = OptString("", "Optional JSON file from prior OSINT modules", required=False)
    enrich = OptBool(True, "Query public Blockchair API for address metadata", required=False)
    max_addresses = OptString("12", "Maximum addresses to enrich", required=False)
    timeout = OptString("12", "HTTP timeout in seconds", required=False)
    nano_rpc = OptString("rainstorm.city/api", "Public Nano node RPC (host/path) for Nano account lookups", required=False)
    output_file = OptString("", "Optional JSON output file", required=False)

    BTC_RE = re.compile(r"\b((?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62})\b")
    ETH_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")
    # Nano (XNO) account: nano_ (or legacy xrb_) prefix, 60 base32 characters.
    NANO_RE = re.compile(r"\b((?:nano|xrb)_[13][13456789abcdefghijkmnopqrstuwxyz]{59})\b")
    NANO_RAW_PER_XNO = 10 ** 30

    def _to_int(self, value, default_value):
        try:
            return max(1, int(str(value).strip()))
        except Exception:
            return default_value

    def _http_get_host(self, host, path, timeout_seconds, headers=None):
        old_target = self.target
        try:
            self.target = host
            self.port = 443
            self.ssl = True
            return self.http_request(
                method="GET",
                path=path,
                allow_redirects=True,
                timeout=timeout_seconds,
                headers=headers or {"User-Agent": "KittyOSINT/1.0"},
            )
        except Exception:
            return None
        finally:
            self.target = old_target

    def _http_post_json_host(self, host, path, payload, timeout_seconds):
        old_target = self.target
        try:
            self.target = host
            self.port = 443
            self.ssl = True
            return self.http_request(
                method="POST",
                path=path,
                data=json.dumps(payload),
                allow_redirects=False,
                timeout=timeout_seconds,
                headers={"User-Agent": "KittyOSINT/1.0", "Content-Type": "application/json"},
            )
        except Exception:
            return None
        finally:
            self.target = old_target

    def _load_source_blob(self, path):
        if not path:
            return ""
        try:
            with open(str(path), "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return json.dumps(data)
        except Exception:
            try:
                with open(str(path), "r", encoding="utf-8") as handle:
                    return handle.read()
            except Exception:
                return ""

    def _extract_addresses(self, blob):
        btc = list(dict.fromkeys(self.BTC_RE.findall(blob or "")))
        eth = list(dict.fromkeys(self.ETH_RE.findall(blob or "")))
        # xrb_ and nano_ spell the same account; keep one, in the nano_ form.
        nano = list(dict.fromkeys("nano_" + a.split("_", 1)[1] for a in self.NANO_RE.findall(blob or "")))
        return btc, eth, nano

    def _blockchair_btc(self, address, timeout_seconds):
        path = f"/bitcoin/dashboards/address/{address}?limit=1"
        resp = self._http_get_host("api.blockchair.com", path, timeout_seconds)
        if not resp or resp.status_code != 200:
            return {}
        try:
            data = resp.json()
            row = (data.get("data") or {}).get(address) or {}
            addr = row.get("address") or {}
            return {
                "balance_sat": addr.get("balance"),
                "tx_count": addr.get("transaction_count"),
                "received_sat": addr.get("received"),
            }
        except Exception:
            return {}

    def _blockchair_eth(self, address, timeout_seconds):
        path = f"/ethereum/dashboards/address/{address}?limit=1"
        resp = self._http_get_host("api.blockchair.com", path, timeout_seconds)
        if not resp or resp.status_code != 200:
            return {}
        try:
            data = resp.json()
            row = (data.get("data") or {}).get(address) or {}
            addr = row.get("address") or {}
            return {
                "balance_wei": addr.get("balance"),
                "tx_count": addr.get("transaction_count"),
            }
        except Exception:
            return {}

    def _nano_account(self, address, timeout_seconds):
        rpc = str(self.nano_rpc or "").strip()
        rpc = re.sub(r"^https?://", "", rpc)
        host, _, path = rpc.partition("/")
        if not host:
            return {}
        payload = {"action": "account_info", "account": address, "receivable": "true"}
        resp = self._http_post_json_host(host, "/" + path, payload, timeout_seconds)
        if not resp or resp.status_code != 200:
            return {}
        try:
            data = resp.json()
        except Exception:
            return {}
        if not isinstance(data, dict):
            return {}
        if data.get("error") == "Account not found":
            # Valid address, but no block was ever published for it.
            return {"opened": False}
        if "balance" not in data:
            return {}
        try:
            balance_raw = int(data.get("balance"))
        except (TypeError, ValueError):
            return {}
        meta = {
            "opened": True,
            "balance_raw": str(balance_raw),
            "balance_xno": self._raw_to_xno(balance_raw),
            "block_count": data.get("block_count"),
        }
        receivable = data.get("receivable") or data.get("pending")
        if receivable is not None:
            meta["receivable_raw"] = str(receivable)
        return meta

    def _raw_to_xno(self, raw):
        whole, frac = divmod(int(raw), self.NANO_RAW_PER_XNO)
        frac_text = str(frac).rjust(30, "0").rstrip("0")
        return f"{whole}.{frac_text}" if frac_text else str(whole)

    def run(self):
        seed = str(self.target or "").strip()
        if not seed:
            print_error("target is required")
            return {"error": "invalid target"}

        timeout_seconds = self._to_int(self.timeout, 12)
        max_addresses = self._to_int(self.max_addresses, 12)
        blob = seed + "\n" + self._load_source_blob(self.source_file)
        btc_list, eth_list, nano_list = self._extract_addresses(blob)

        findings = []
        for addr in btc_list[:max_addresses]:
            meta = self._blockchair_btc(addr, timeout_seconds) if self.enrich else {}
            findings.append({
                "address": addr,
                "chain": "bitcoin",
                "source": "regex_extract",
                "enrichment": meta,
                "confidence": 85 if meta else 70,
                "source_url": f"https://blockchair.com/bitcoin/address/{addr}",
            })
        for addr in eth_list[:max_addresses]:
            meta = self._blockchair_eth(addr, timeout_seconds) if self.enrich else {}
            findings.append({
                "address": addr,
                "chain": "ethereum",
                "source": "regex_extract",
                "enrichment": meta,
                "confidence": 85 if meta else 70,
                "source_url": f"https://blockchair.com/ethereum/address/{addr}",
            })
        for addr in nano_list[:max_addresses]:
            meta = self._nano_account(addr, timeout_seconds) if self.enrich else {}
            findings.append({
                "address": addr,
                "chain": "nano",
                "source": "regex_extract",
                "enrichment": meta,
                "confidence": 85 if meta else 70,
                "source_url": f"https://nanexplorer.com/nano/account/{addr}",
            })

        result = {
            "target": seed,
            "findings": findings,
            "addresses": [f["address"] for f in findings],
            "crypto_addresses": [f["address"] for f in findings],
            "address_count": len(findings),
            "source_urls": [f.get("source_url") for f in findings if f.get("source_url")],
        }

        if not findings:
            print_info("No cryptocurrency addresses found in seed or source file")
        else:
            print_success(f"Crypto addresses extracted/enriched: {len(findings)}")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as handle:
                    json.dump(result, handle, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")

        return result
