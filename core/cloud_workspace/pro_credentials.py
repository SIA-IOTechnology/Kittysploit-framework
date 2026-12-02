"""Encrypted Pro / KittyEngage API credentials (database-backed)."""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

from core.cloud_workspace.config import (
    DEFAULT_PRO_API_URL,
    effective_pro_api_url,
    load_global_config,
    save_global_config,
)
from core.service_secrets import SERVICE_KITTYENGAGE, get_service_secret_store


def _legacy_token() -> Optional[str]:
    cfg = load_global_config()
    token = (cfg.get("api_token") or "").strip()
    return token or None


def _env_token() -> Optional[str]:
    token = (
        os.environ.get("KITTYSPLOIT_PRO_API_TOKEN")
        or os.environ.get("KITTYENGAGE_API_TOKEN")
        or ""
    ).strip()
    return token or None


def migrate_legacy_global_token(framework: Any) -> bool:
    """Move plaintext api_token from ~/.kittysploit/cloud/global.json into the DB."""
    cfg = load_global_config()
    token = (cfg.get("api_token") or "").strip()
    if not token:
        return False
    base = effective_pro_api_url(cfg)
    store = get_service_secret_store(framework)
    store.set(SERVICE_KITTYENGAGE, token, settings={"api_base_url": base})
    cfg.pop("api_token", None)
    save_global_config(cfg)
    return True


def get_pro_credentials(
    framework: Optional[Any] = None,
    *,
    migrate: bool = True,
) -> Dict[str, Any]:
    """
    Return api_token, api_base_url, source (db|legacy|env|none), and optional profile fields.
    """
    cfg = load_global_config()
    base = effective_pro_api_url(cfg)
    out: Dict[str, Any] = {
        "api_token": None,
        "api_base_url": base,
        "source": "none",
        "actor": None,
        "role": None,
        "stored_in_db": False,
    }

    if framework is not None:
        try:
            row = get_service_secret_store(framework).get(SERVICE_KITTYENGAGE)
            if row and str(row.get("secret") or "").strip():
                settings = row.get("settings") if isinstance(row.get("settings"), dict) else {}
                out["api_token"] = str(row["secret"]).strip()
                out["api_base_url"] = (
                    str(settings.get("api_base_url") or "").strip().rstrip("/") or base
                )
                out["actor"] = settings.get("last_actor")
                out["role"] = settings.get("last_role")
                out["source"] = "db"
                out["stored_in_db"] = True
                return out
        except RuntimeError:
            pass
        if migrate:
            try:
                if migrate_legacy_global_token(framework):
                    return get_pro_credentials(framework, migrate=False)
            except RuntimeError:
                pass

    legacy = _legacy_token()
    if legacy:
        out["api_token"] = legacy
        out["source"] = "legacy"
        return out

    env = _env_token()
    if env:
        out["api_token"] = env
        out["source"] = "env"
        return out

    return out


def is_pro_logged_in(framework: Optional[Any] = None) -> bool:
    return bool(get_pro_credentials(framework).get("api_token"))


def save_pro_credentials(
    framework: Any,
    *,
    api_token: str,
    api_base_url: str,
    profile: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Persist API key encrypted in service_secrets; keep only api_base_url on disk."""
    token = (api_token or "").strip()
    if not token:
        raise ValueError("API token is empty")
    base = (api_base_url or DEFAULT_PRO_API_URL).strip().rstrip("/")
    settings: Dict[str, Any] = {"api_base_url": base}
    if profile:
        if profile.get("actor"):
            settings["last_actor"] = profile["actor"]
        if profile.get("role"):
            settings["last_role"] = profile["role"]
    save_global_config({"api_base_url": base})
    store = get_service_secret_store(framework)
    saved = store.set(SERVICE_KITTYENGAGE, token, settings=settings)
    cfg = load_global_config()
    if cfg.get("api_token"):
        cfg.pop("api_token", None)
        save_global_config(cfg)
    return saved


def clear_pro_credentials(framework: Any) -> bool:
    """Remove stored Pro API key from the database."""
    try:
        return get_service_secret_store(framework).clear(SERVICE_KITTYENGAGE)
    except RuntimeError:
        return False