"""Sync KittySploit cloud product API keys after marketplace login.

Valid keys for Collaboration Cloud (``kittysproxy-collab``) and Side Channel
(``kittyproxy-sidechannel``) are stored encrypted in ``service_secrets`` and
mirrored into ``config.toml`` under ``[KITTYPROXY]`` for KittyProxy.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.service_secrets import (
    SERVICE_KITTYPROXY_COLLAB,
    SERVICE_KITTYPROXY_SIDECHANNEL,
    get_service_secret_store,
)

_COLLAB_SAAS_PRODUCTION = "https://collab.kittysploit.com"
_SIDECHANNEL_SAAS_PRODUCTION = "https://sidechannel.kittysploit.com"

_PRODUCT_ALIASES = {
    "kittysproxy-collab": SERVICE_KITTYPROXY_COLLAB,
    "kittyproxy-collab": SERVICE_KITTYPROXY_COLLAB,
    "kittysproxy_collab": SERVICE_KITTYPROXY_COLLAB,
    "collaboration": SERVICE_KITTYPROXY_COLLAB,
    "collab": SERVICE_KITTYPROXY_COLLAB,
    "kittyproxy-sidechannel": SERVICE_KITTYPROXY_SIDECHANNEL,
    "kittysproxy-sidechannel": SERVICE_KITTYPROXY_SIDECHANNEL,
    "kittyproxy_sidechannel": SERVICE_KITTYPROXY_SIDECHANNEL,
    "sidechannel": SERVICE_KITTYPROXY_SIDECHANNEL,
    "side-channel": SERVICE_KITTYPROXY_SIDECHANNEL,
}

_KITTYPROXY_SECTION_RE = re.compile(
    r"(?ms)^\s*\[(?:KITTYPROXY|kittyproxy)\]\s*\n.*?(?=^\s*\[|\Z)"
)


def _collab_saas_url() -> str:
    explicit = (
        os.getenv("KITTYPROXY_COLLAB_SAAS_URL", "").strip()
        or os.getenv("COLLAB_SAAS_URL", "").strip()
    )
    if explicit:
        return explicit.rstrip("/")
    staging = (os.getenv("KITTYPROXY_COLLAB_STAGING") or "").strip().lower()
    if staging in ("1", "true", "yes", "on"):
        return "http://51.254.133.107:9000"
    return _COLLAB_SAAS_PRODUCTION


def _sidechannel_saas_url() -> str:
    explicit = (
        os.getenv("KITTYPROXY_SIDECHANNEL_SAAS_URL", "").strip()
        or os.getenv("SIDECHANNEL_SAAS_URL", "").strip()
    )
    if explicit:
        return explicit.rstrip("/")
    staging = (os.getenv("KITTYPROXY_SIDECHANNEL_STAGING") or "").strip().lower()
    if staging in ("1", "true", "yes", "on"):
        return "http://51.254.133.107:9009"
    return _SIDECHANNEL_SAAS_PRODUCTION


def _normalize_product(raw: Any) -> Optional[str]:
    token = str(raw or "").strip().lower().replace(" ", "-")
    if not token:
        return None
    return _PRODUCT_ALIASES.get(token)


def _validate_api_key_at(api_key: str, base_url: str) -> bool:
    key = (api_key or "").strip()
    if not key:
        return False
    url = f"{base_url.rstrip('/')}/api/auth/validate-api-key"
    req = urllib.request.Request(
        url,
        headers={
            "X-API-Key": key,
            "User-Agent": "Kittysploit-Framework/2.0",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError:
        return False
    except Exception:
        return False
    try:
        data = json.loads(body)
    except Exception:
        return False
    return bool(data.get("valid") is True and data.get("token"))


def _validate_for_service(service: str, api_key: str) -> bool:
    if service == SERVICE_KITTYPROXY_COLLAB:
        return _validate_api_key_at(api_key, _collab_saas_url())
    if service == SERVICE_KITTYPROXY_SIDECHANNEL:
        return _validate_api_key_at(api_key, _sidechannel_saas_url())
    return False


def _iter_keys_from_payload(payload: Any) -> Iterable[Tuple[Optional[str], str]]:
    if not isinstance(payload, dict):
        return
    for container_key in (
        "framework_credentials",
        "cloud_credentials",
        "product_api_keys",
        "framework_api_keys",
        "api_keys",
        "credentials",
    ):
        block = payload.get(container_key)
        if isinstance(block, dict):
            for prod, value in block.items():
                key = value if isinstance(value, str) else None
                if isinstance(value, dict):
                    key = value.get("api_key") or value.get("key") or value.get("token")
                if key and str(key).strip():
                    yield _normalize_product(prod), str(key).strip()
        elif isinstance(block, list):
            for row in block:
                if isinstance(row, str) and row.strip():
                    yield None, row.strip()
                    continue
                if not isinstance(row, dict):
                    continue
                key = (
                    row.get("api_key")
                    or row.get("key")
                    or row.get("token")
                    or row.get("secret")
                )
                if key and str(key).strip():
                    prod = row.get("product") or row.get("service") or row.get("name") or row.get("type")
                    yield _normalize_product(prod), str(key).strip()


def _fetch_remote_keys(registry_url: str, bearer_token: str) -> List[Tuple[Optional[str], str]]:
    base = (registry_url or "").rstrip("/")
    token = (bearer_token or "").strip()
    if not base or not token:
        return []
    paths = (
        "/api/cli/account/framework-credentials",
        "/api/cli/framework-credentials",
        "/api/cli/cloud-credentials",
    )
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Kittysploit-Framework/2.0",
    }
    for path in paths:
        req = urllib.request.Request(f"{base}{path}", headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 405):
                continue
            return []
        except Exception:
            continue
        try:
            payload = json.loads(raw)
        except Exception:
            continue
        rows = list(_iter_keys_from_payload(payload))
        if rows:
            return rows
        if isinstance(payload, list):
            return list(_iter_keys_from_payload({"api_keys": payload}))
    return []


def _config_toml_path() -> Path:
    try:
        from core.config import Config

        inst = Config.get_instance()
        if inst.config_file:
            return Path(inst.config_file).expanduser()
    except Exception:
        pass
    return Path.home() / ".kittysploit" / "config.toml"


def _upsert_kittyproxy_toml(*, collaboration: Optional[str], sidechannel: Optional[str]) -> None:
    try:
        from core.utils.kittyproxy_path import ensure_kittyproxy_path

        if ensure_kittyproxy_path():
            from kittyproxy.collab_credentials import (  # type: ignore
                save_persisted_collab_api_key,
                save_persisted_sidechannel_api_key,
            )

            if collaboration:
                save_persisted_collab_api_key(collaboration)
            if sidechannel:
                save_persisted_sidechannel_api_key(sidechannel)
            return
    except Exception:
        pass

    path = _config_toml_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    keys = {"collaboration_api_key": "", "sidechannel_api_key": ""}
    match = _KITTYPROXY_SECTION_RE.search(text)
    if match:
        for line in match.group(0).splitlines():
            line = line.strip()
            if line.startswith("collaboration_api_key") and "=" in line:
                keys["collaboration_api_key"] = _parse_toml_value(line.split("=", 1)[1])
            elif line.startswith("sidechannel_api_key") and "=" in line:
                keys["sidechannel_api_key"] = _parse_toml_value(line.split("=", 1)[1])
        text = _KITTYPROXY_SECTION_RE.sub("", text).rstrip()
    if collaboration:
        keys["collaboration_api_key"] = collaboration.strip()
    if sidechannel:
        keys["sidechannel_api_key"] = sidechannel.strip()
    section_lines = ["[KITTYPROXY]"]
    if keys["collaboration_api_key"]:
        section_lines.append(f"collaboration_api_key = {json.dumps(keys['collaboration_api_key'])}")
    if keys["sidechannel_api_key"]:
        section_lines.append(f"sidechannel_api_key = {json.dumps(keys['sidechannel_api_key'])}")
    if len(section_lines) > 1:
        section = "\n".join(section_lines) + "\n"
        text = (text.rstrip() + "\n\n" + section) if text else section
    path.write_text(text, encoding="utf-8")
    try:
        if os.name != "nt":
            path.chmod(0o600)
    except Exception:
        pass


def _parse_toml_value(raw: str) -> str:
    raw = (raw or "").strip()
    try:
        return json.loads(raw.replace("'", '"'))
    except Exception:
        return raw.strip('"').strip("'")


def _register_service_key(framework: Any, service: str, api_key: str) -> bool:
    if not _validate_for_service(service, api_key):
        return False
    settings = {
        "validated_at": datetime.utcnow().isoformat() + "Z",
        "saas_url": (
            _collab_saas_url()
            if service == SERVICE_KITTYPROXY_COLLAB
            else _sidechannel_saas_url()
        ),
    }
    get_service_secret_store(framework).set(service, api_key.strip(), settings=settings)
    collab = api_key if service == SERVICE_KITTYPROXY_COLLAB else None
    side = api_key if service == SERVICE_KITTYPROXY_SIDECHANNEL else None
    _upsert_kittyproxy_toml(collaboration=collab, sidechannel=side)
    return True


def sync_after_market_login(
    framework: Any,
    login_payload: Dict[str, Any],
    *,
    registry_url: str,
    bearer_token: str,
) -> Dict[str, Any]:
    """Pull framework product keys from login JSON and/or SaaS API; persist valid ones."""
    out: Dict[str, Any] = {
        "registered": [],
        "skipped": [],
        "errors": [],
    }
    candidates: List[Tuple[Optional[str], str]] = []
    candidates.extend(list(_iter_keys_from_payload(login_payload or {})))
    candidates.extend(_fetch_remote_keys(registry_url, bearer_token))
    if not candidates:
        return out

    assigned = {SERVICE_KITTYPROXY_COLLAB: "", SERVICE_KITTYPROXY_SIDECHANNEL: ""}
    for product, key in candidates:
        if product in assigned:
            if assigned[product]:
                continue
            try:
                if _register_service_key(framework, product, key):
                    assigned[product] = key
                    out["registered"].append(product)
                else:
                    out["skipped"].append({"product": product, "reason": "invalid"})
            except Exception as exc:
                out["errors"].append(f"{product}: {exc}")
            continue
        for service in (SERVICE_KITTYPROXY_COLLAB, SERVICE_KITTYPROXY_SIDECHANNEL):
            if assigned[service]:
                continue
            try:
                if _register_service_key(framework, service, key):
                    assigned[service] = key
                    out["registered"].append(service)
                    break
            except Exception as exc:
                out["errors"].append(f"{service}: {exc}")
        else:
            out["skipped"].append({"key_prefix": key[:8] + "…", "reason": "no_matching_product"})

    return out


def get_stored_product_key(framework: Any, service: str) -> Optional[str]:
    try:
        row = get_service_secret_store(framework).get(str(service or "").strip().lower())
        if row and str(row.get("secret") or "").strip():
            return str(row["secret"]).strip()
    except RuntimeError:
        pass
    return None