#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Load Telegram bot settings (~/.kittysploit/telegram.toml or env)."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence

_TOKEN_RE = re.compile(r"^\d{8,12}:[A-Za-z0-9_-]{20,}$")

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore

DEFAULT_TEMPLATE = """# KittySploit Telegram remote control
# Copy to ~/.kittysploit/telegram.toml

[telegram]
# From @BotFather (or reuse providers.telegram.bot_token in osint.toml)
bot_token = ""

# Numeric Telegram user/group chat IDs allowed to control this framework.
# Get yours: message the bot, then run `telegram config` in the console.
allowed_chat_ids = []

# Long-polling timeout (seconds, 1–50)
poll_timeout = 50

# viewer = read-only + search/use/set/sessions/jobs; operator = run/listen/exec/kill
role = "viewer"

# Legacy alias for role = "operator"
dangerous_consent = false

# Auto-start the bot when launching: python kittyconsole.py --telegram
autostart = false
"""

_CONFIG_FILENAMES = (
    Path(os.environ.get("KITTYSPLOIT_HOME", "")) / "telegram.toml" if os.environ.get("KITTYSPLOIT_HOME") else None,
    Path.home() / ".kittysploit" / "telegram.toml",
    Path("config") / "telegram.toml",
)


def config_paths() -> List[Path]:
    paths: List[Path] = []
    env_path = (os.environ.get("KITTYSPLOIT_TELEGRAM_CONFIG") or "").strip()
    if env_path:
        paths.append(Path(env_path))
    for candidate in _CONFIG_FILENAMES:
        if candidate is not None:
            paths.append(candidate)
    return paths


def first_existing_config() -> Optional[Path]:
    for path in config_paths():
        if path.is_file():
            return path
    return None


def default_config_path() -> Path:
    return Path.home() / ".kittysploit" / "telegram.toml"


def _load_toml(path: Path) -> Dict[str, Any]:
    if tomllib is None:
        return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError:
        return {}
    except Exception:
        return {}


def _parse_chat_ids(raw: Any) -> List[int]:
    if raw is None:
        return []
    if isinstance(raw, int):
        return [raw]
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
        out: List[int] = []
        for part in parts:
            try:
                out.append(int(part))
            except ValueError:
                continue
        return out
    if isinstance(raw, Sequence):
        out: List[int] = []
        for item in raw:
            try:
                out.append(int(item))
            except (TypeError, ValueError):
                continue
        return out
    return []


def validate_bot_token(token: str) -> Optional[str]:
    """
    Return an English error hint if the token shape is wrong, else None.
    Telegram always issues tokens as <numeric_bot_id>:<secret>.
    """
    value = (token or "").strip()
    if not value:
        return "bot_token is empty"
    if " " in value:
        return "bot_token must not contain spaces"
    if ":" not in value:
        return (
            "bot_token is missing the numeric id prefix. "
            "Copy the full token from @BotFather (format: 123456789:AAH...)"
        )
    prefix, _secret = value.split(":", 1)
    if not prefix.isdigit():
        return "bot_token must start with digits before ':'"
    if not _TOKEN_RE.match(value):
        return "bot_token does not look like a Telegram API token from @BotFather"
    return None


def resolve_bot_token(explicit: str = "") -> str:
    token = (explicit or "").strip()
    if token:
        return token
    token = (os.environ.get("KITTYSPLOIT_TELEGRAM_BOT_TOKEN") or "").strip()
    if token:
        return token

    existing = first_existing_config()
    if existing:
        section = _load_toml(existing).get("telegram") or {}
        token = str(section.get("bot_token") or "").strip()
        if token:
            return token

    try:
        from core.osint.config import OsintConfig
        from core.osint.providers import telegram_bot_token

        token = telegram_bot_token("")
        if token:
            return token
    except Exception:
        pass

    return ""


def resolve_allowed_chat_ids(explicit: Optional[Sequence[int]] = None) -> List[int]:
    if explicit is not None:
        return list(explicit)

    env = (os.environ.get("KITTYSPLOIT_TELEGRAM_ALLOWED_CHAT_IDS") or "").strip()
    if env:
        parsed = _parse_chat_ids(env)
        if parsed:
            return parsed

    existing = first_existing_config()
    if existing:
        section = _load_toml(existing).get("telegram") or {}
        parsed = _parse_chat_ids(section.get("allowed_chat_ids"))
        if parsed:
            return parsed

    return []


def resolve_operator_role(
    *,
    explicit: Optional[bool] = None,
    dangerous_consent: bool = False,
    section: Optional[Dict[str, Any]] = None,
) -> bool:
    if explicit is not None:
        return bool(explicit)
    env_role = (os.environ.get("KITTYSPLOIT_TELEGRAM_ROLE") or "").strip().lower()
    if env_role == "operator":
        return True
    if env_role == "viewer":
        return False
    sec = section or {}
    role = str(sec.get("role") or "").strip().lower()
    if role == "operator":
        return True
    if role == "viewer":
        return False
    return bool(dangerous_consent or sec.get("dangerous_consent"))


def load_settings(
    *,
    bot_token: str = "",
    allowed_chat_ids: Optional[Sequence[int]] = None,
    dangerous_consent: Optional[bool] = None,
    operator: Optional[bool] = None,
    poll_timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Merge file, env, and CLI overrides."""
    section: Dict[str, Any] = {}
    existing = first_existing_config()
    if existing:
        section = dict(_load_toml(existing).get("telegram") or {})

    token = resolve_bot_token(bot_token)
    chat_ids = resolve_allowed_chat_ids(allowed_chat_ids)

    if dangerous_consent is None:
        env_danger = (os.environ.get("KITTYSPLOIT_TELEGRAM_DANGEROUS_CONSENT") or "").strip().lower()
        if env_danger in ("1", "true", "yes", "on"):
            dangerous_consent = True
        elif bool(section.get("dangerous_consent")):
            dangerous_consent = True
        else:
            dangerous_consent = False

    if poll_timeout is None:
        try:
            poll_timeout = int(section.get("poll_timeout") or 50)
        except (TypeError, ValueError):
            poll_timeout = 50
    poll_timeout = max(1, min(50, int(poll_timeout)))
    is_operator = resolve_operator_role(
        explicit=operator,
        dangerous_consent=bool(dangerous_consent),
        section=section,
    )

    return {
        "config_path": str(existing) if existing else str(default_config_path()),
        "bot_token": token,
        "allowed_chat_ids": chat_ids,
        "dangerous_consent": is_operator,
        "operator": is_operator,
        "role": "operator" if is_operator else "viewer",
        "poll_timeout": poll_timeout,
    }


def ensure_config_template() -> Path:
    path = default_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        path.write_text(DEFAULT_TEMPLATE, encoding="utf-8")
    return path