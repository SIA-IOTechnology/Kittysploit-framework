#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Persist KittyMission LLM providers — many configured, exactly one active."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

from interfaces.command_system.builtin.agent.run_store import atomic_write_json
from interfaces.command_system.builtin.agent.local_llm import probe_local_llm_reachable


CONFIG_NAME = "llm_providers.json"
_PROVIDER_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

_BUILTIN_PRESETS: List[Dict[str, Any]] = [
    {
        "id": "ollama-local",
        "label": "Ollama (localhost)",
        "kind": "ollama",
        "endpoint": "http://127.0.0.1:11434/api/chat",
        "model": "llama3.1:8b",
        "api_key": "",
    },
    {
        "id": "lmstudio-local",
        "label": "LM Studio (OpenAI API)",
        "kind": "openai",
        "endpoint": "http://127.0.0.1:1234/v1/chat/completions",
        "model": "local-model",
        "api_key": "",
    },
    {
        "id": "openai-cloud",
        "label": "OpenAI",
        "kind": "openai",
        "endpoint": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
        "api_key": "",
    },
    {
        "id": "groq-cloud",
        "label": "Groq",
        "kind": "openai",
        "endpoint": "https://api.groq.com/openai/v1/chat/completions",
        "model": "llama-3.3-70b-versatile",
        "api_key": "",
    },
]


def _agent_home() -> Path:
    return Path(os.environ.get("KITTYSPLOIT_AGENT_HOME", "~/.kittysploit/agent")).expanduser()


def config_path() -> Path:
    return _agent_home() / CONFIG_NAME


def _read_json(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _default_document() -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "active_id": "ollama-local",
        "providers": [dict(row) for row in _BUILTIN_PRESETS],
    }


def load_document() -> Dict[str, Any]:
    path = config_path()
    doc = _read_json(path)
    if not doc.get("providers"):
        doc = _default_document()
        save_document(doc)
        return doc
    if not doc.get("active_id"):
        providers = doc.get("providers") or []
        if providers:
            doc["active_id"] = str(providers[0].get("id") or "")
    return doc


def save_document(doc: Dict[str, Any]) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(path, doc)


def _find_provider(doc: Mapping[str, Any], provider_id: str) -> Optional[Dict[str, Any]]:
    for row in doc.get("providers") or []:
        if isinstance(row, dict) and str(row.get("id") or "") == provider_id:
            return row
    return None


def get_active_provider() -> Optional[Dict[str, Any]]:
    doc = load_document()
    active = str(doc.get("active_id") or "").strip()
    if not active:
        return None
    row = _find_provider(doc, active)
    return dict(row) if row else None


def public_provider(row: Mapping[str, Any]) -> Dict[str, Any]:
    key = str(row.get("api_key") or "")
    preview = ""
    if key:
        preview = f"…{key[-4:]}" if len(key) > 4 else "••••"
    return {
        "id": str(row.get("id") or ""),
        "label": str(row.get("label") or row.get("id") or ""),
        "kind": str(row.get("kind") or "ollama"),
        "endpoint": str(row.get("endpoint") or ""),
        "model": str(row.get("model") or ""),
        "api_key_set": bool(key),
        "api_key_preview": preview,
    }


def list_providers_public() -> Dict[str, Any]:
    doc = load_document()
    active = str(doc.get("active_id") or "")
    rows = [public_provider(row) for row in doc.get("providers") or [] if isinstance(row, dict)]
    return {"active_id": active, "providers": rows}


def _validate_id(provider_id: str) -> str:
    token = str(provider_id or "").strip().lower()
    if not token or not _PROVIDER_ID.match(token):
        raise ValueError("invalid_provider_id")
    return token


def upsert_provider(payload: Mapping[str, Any]) -> Dict[str, Any]:
    doc = load_document()
    provider_id = _validate_id(str(payload.get("id") or ""))
    providers: List[Dict[str, Any]] = [
        dict(row) for row in doc.get("providers") or [] if isinstance(row, dict)
    ]
    existing = next((row for row in providers if str(row.get("id") or "") == provider_id), None)
    label = str(payload.get("label") or (existing or {}).get("label") or provider_id).strip()
    kind = str(payload.get("kind") or (existing or {}).get("kind") or "ollama").strip().lower()
    if kind not in {"ollama", "openai"}:
        kind = "openai" if "/v1/" in str(payload.get("endpoint") or "") else "ollama"
    endpoint = str(payload.get("endpoint") or (existing or {}).get("endpoint") or "").strip()
    model = str(payload.get("model") or (existing or {}).get("model") or "").strip()
    if not endpoint or not model:
        raise ValueError("endpoint_and_model_required")
    api_key = str(payload.get("api_key") or "").strip()
    row = {
        "id": provider_id,
        "label": label,
        "kind": kind,
        "endpoint": endpoint,
        "model": model,
        "api_key": api_key if api_key else str((existing or {}).get("api_key") or ""),
    }
    if existing:
        providers = [row if str(r.get("id") or "") == provider_id else r for r in providers]
    else:
        providers.append(row)
    doc["providers"] = providers
    if not doc.get("active_id"):
        doc["active_id"] = provider_id
    save_document(doc)
    return {"ok": True, "provider": public_provider(row)}


def activate_provider(provider_id: str) -> Dict[str, Any]:
    doc = load_document()
    token = _validate_id(provider_id)
    if not _find_provider(doc, token):
        return {"ok": False, "error": "not_found"}
    doc["active_id"] = token
    save_document(doc)
    sync_model_router_env()
    return {"ok": True, "active_id": token, "provider": public_provider(_find_provider(doc, token) or {})}


def delete_provider(provider_id: str) -> Dict[str, Any]:
    doc = load_document()
    token = _validate_id(provider_id)
    providers = [row for row in doc.get("providers") or [] if str(row.get("id") or "") != token]
    if len(providers) == len(doc.get("providers") or []):
        return {"ok": False, "error": "not_found"}
    if len(providers) < 1:
        return {"ok": False, "error": "last_provider"}
    doc["providers"] = providers
    if str(doc.get("active_id") or "") == token:
        doc["active_id"] = str(providers[0].get("id") or "")
    save_document(doc)
    sync_model_router_env()
    return {"ok": True, "active_id": doc.get("active_id")}


def sync_model_router_env() -> None:
    """Push active model names to env for specialist/small-strong routing."""
    active = get_active_provider()
    if not active:
        return
    model = str(active.get("model") or "").strip()
    if model:
        os.environ["KITTYSPLOIT_AGENT_LLM_SMALL"] = model
        os.environ["KITTYSPLOIT_AGENT_LLM_STRONG"] = model
        os.environ["KITTYSPLOIT_LLM_ENDPOINT"] = str(active.get("endpoint") or "")
    key = str(active.get("api_key") or "").strip()
    if key:
        os.environ["KITTYMCP_OLLAMA_API_KEY"] = key


def active_llm_cli_args() -> List[str]:
    active = get_active_provider()
    if not active:
        return []
    endpoint = str(active.get("endpoint") or "").strip()
    model = str(active.get("model") or "").strip()
    if not endpoint or not model:
        return []
    return ["--llm-local", "--llm-model", model, "--llm-endpoint", endpoint]


def active_llm_env() -> Dict[str, str]:
    active = get_active_provider()
    if not active:
        return {}
    out: Dict[str, str] = {}
    model = str(active.get("model") or "").strip()
    endpoint = str(active.get("endpoint") or "").strip()
    if model:
        out["KITTYSPLOIT_AGENT_LLM_SMALL"] = model
        out["KITTYSPLOIT_AGENT_LLM_STRONG"] = model
    if endpoint:
        out["KITTYSPLOIT_LLM_ENDPOINT"] = endpoint
    key = str(active.get("api_key") or "").strip()
    if key:
        out["KITTYMCP_OLLAMA_API_KEY"] = key
    return out


def _openai_probe(endpoint: str, api_key: str, timeout: float = 4.0) -> Dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    base = endpoint
    if "/chat/completions" in endpoint:
        base = endpoint.rsplit("/v1/", 1)[0] + "/v1/models"
    elif not endpoint.endswith("/models"):
        parts = urlsplit(endpoint)
        base = f"{parts.scheme}://{parts.netloc}/v1/models"
    request = urllib.request.Request(base, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            code = int(getattr(response, "status", 200) or 200)
            return {"ok": code < 400, "status": code, "probe_url": base}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": str(exc.reason or exc)[:200], "probe_url": base}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200], "probe_url": base}


def _probe_ollama_tags(chat_endpoint: str, *, timeout: float = 3.0) -> bool:
    root = chat_endpoint.split("/api/")[0].rstrip("/")
    tags_url = f"{root}/api/tags"
    request = urllib.request.Request(tags_url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(getattr(response, "status", 200) or 200) < 400
    except Exception:
        return False


def probe_provider(provider_id: str) -> Dict[str, Any]:
    doc = load_document()
    row = _find_provider(doc, str(provider_id or "").strip())
    if not row:
        return {"ok": False, "error": "not_found"}
    endpoint = str(row.get("endpoint") or "")
    kind = str(row.get("kind") or "ollama").lower()
    api_key = str(row.get("api_key") or "")
    if kind == "ollama":
        chat_endpoint = endpoint if "/api/chat" in endpoint else f"{endpoint.rstrip('/')}/api/chat"
        ok = probe_local_llm_reachable(chat_endpoint) or _probe_ollama_tags(chat_endpoint)
        return {"ok": ok, "kind": kind, "endpoint": endpoint, "model": row.get("model")}
    result = _openai_probe(endpoint, api_key)
    result.update({"kind": kind, "endpoint": endpoint, "model": row.get("model")})
    return result