"""On-disk configuration for cloud workspace links."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from core.cloud_workspace.types import CloudLinkConfig

LOCAL_PRO_API_URL = "http://127.0.0.1:8791"
PRODUCTION_PRO_API_URL = "https://api.kittysploit.com/v1/engage"

# Local simulation only (kittyengage-server). Override with KITTYSPLOIT_PRO_TEAM_SECRET.
DEV_LOCAL_TEAM_PASSPHRASE = os.environ.get("KITTYSPLOIT_PRO_DEV_TEAM_PASSPHRASE", "toto")

# Local KittyEngage server by default (kittyengage-server). Prod: set KITTYSPLOIT_PRO_API_URL.
DEFAULT_PRO_API_URL = os.environ.get("KITTYSPLOIT_PRO_API_URL", LOCAL_PRO_API_URL)


def _is_local_url(url: str) -> bool:
    u = (url or "").lower()
    return "127.0.0.1" in u or "localhost" in u


def is_local_pro_api(cfg: Optional[Dict[str, Any]] = None) -> bool:
    return _is_local_url(effective_pro_api_url(cfg)) or _is_local_url(DEFAULT_PRO_API_URL)


def dev_team_passphrase(*, api_base_url: Optional[str] = None) -> Optional[str]:
    """Default team secret for local dev when none was entered this session."""
    local = is_local_pro_api() or _is_local_url(api_base_url or "")
    if not local and os.environ.get("KITTYSPLOIT_PRO_DEV", "").lower() not in (
        "1",
        "true",
        "yes",
    ):
        return None
    custom = os.environ.get("KITTYSPLOIT_PRO_TEAM_SECRET") or os.environ.get(
        "KITTYENGAGE_WORKSPACE_SECRET"
    )
    if custom:
        return custom.strip()
    return DEV_LOCAL_TEAM_PASSPHRASE


def effective_pro_api_url(cfg: Optional[Dict[str, Any]] = None) -> str:
    data = cfg if cfg is not None else load_global_config()
    url = (data.get("api_base_url") or DEFAULT_PRO_API_URL).strip().rstrip("/")
    return url or LOCAL_PRO_API_URL


def cloud_config_dir() -> Path:
    base = Path(os.path.expanduser("~/.kittysploit/cloud"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def global_config_path() -> Path:
    return cloud_config_dir() / "global.json"


def pro_prompt_tag(local_workspace: str) -> Optional[str]:
    """Prompt label when this local workspace is on a Pro team engagement."""
    link = load_link(local_workspace)
    if link is None:
        return None
    label = (link.remote_name or "").strip() or link.local_workspace
    return f"pro:{label}"


def is_logged_in(framework=None) -> bool:
    """Prefer core.cloud_workspace.pro_credentials.is_pro_logged_in(framework)."""
    if framework is not None:
        from core.cloud_workspace.pro_credentials import is_pro_logged_in

        return is_pro_logged_in(framework)
    cfg = load_global_config()
    if cfg.get("api_token"):
        return True
    return bool(
        os.environ.get("KITTYSPLOIT_PRO_API_TOKEN")
        or os.environ.get("KITTYENGAGE_API_TOKEN")
    )


def load_global_config() -> Dict[str, Any]:
    path = global_config_path()
    if not path.is_file():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle) or {}
    except (json.JSONDecodeError, OSError):
        return {}


def save_global_config(data: Dict[str, Any]) -> None:
    path = global_config_path()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)


def link_config_path(local_workspace: str) -> Path:
    safe = local_workspace.replace("/", "_").replace("\\", "_")
    return cloud_config_dir() / "links" / f"{safe}.json"


def load_link(local_workspace: str) -> Optional[CloudLinkConfig]:
    path = link_config_path(local_workspace)
    if not path.is_file():
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return CloudLinkConfig.from_dict(json.load(handle))


def save_link(config: CloudLinkConfig) -> None:
    path = link_config_path(config.local_workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(config.to_dict(), handle, indent=2, ensure_ascii=False)


def delete_link(local_workspace: str) -> bool:
    path = link_config_path(local_workspace)
    if path.is_file():
        path.unlink()
        return True
    return False


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()