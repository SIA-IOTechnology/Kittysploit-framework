#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Post-exploitation module suggestions for KittyMission session console."""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, List, Mapping, Optional

from core.module_search import ModuleSearchFilters

# Curated entry points — safe recon/gather first, destructive modules still listed via search.
PINNED_POST: Dict[str, List[Dict[str, str]]] = {
    "windows": [
        {"path": "post/shell/windows/gather/enum_system", "label": "Enum system"},
        {"path": "post/shell/windows/gather/get_computer_detail", "label": "Computer detail"},
        {"path": "post/shell/windows/gather/defender_posture", "label": "Defender posture"},
        {"path": "post/shell/windows/gather/privilege_escalation_surface", "label": "Privesc surface"},
        {"path": "post/shell/windows/gather/hashdump", "label": "Hashdump SAM", "risk": "intrusive"},
        {"path": "post/shell/windows/gather/dump_wifi_keys", "label": "WiFi keys"},
    ],
    "macos": [
        {"path": "post/shell/macos/gather/system_overview", "label": "System overview"},
        {"path": "post/shell/macos/gather/tcc_surfaces", "label": "TCC surface"},
        {"path": "post/shell/macos/gather/keychain_surface", "label": "Keychain surface"},
        {"path": "post/shell/macos/gather/launch_agents_audit", "label": "LaunchAgents"},
    ],
    "linux": [
        {"path": "post/shell/linux/gather/enum_users", "label": "Enum users"},
        {"path": "post/shell/linux/gather/enum_network", "label": "Enum network"},
        {"path": "post/shell/linux/gather/suid_sgid_hunt", "label": "SUID/SGID"},
        {"path": "post/shell/linux/gather/cloud_metadata_check", "label": "Cloud metadata"},
        {"path": "post/shell/linux/gather/gather_credentials", "label": "Credentials", "risk": "intrusive"},
        {"path": "post/shell/linux/busybox/enum_hosts", "label": "Busybox hosts"},
    ],
    "browser": [
        {"path": "post/browser/gather/session_context", "label": "Browser session context"},
        {"path": "post/browser/gather/cookies_storage_inventory", "label": "Cookies & storage"},
        {"path": "post/browser/gather/get_cookies", "label": "Get cookies"},
        {"path": "post/browser/manage/keylogger", "label": "Keylogger", "risk": "intrusive"},
        {"path": "post/browser/exploit/misc/pastejacking", "label": "Pastejacking exploit", "risk": "intrusive"},
        {"path": "post/browser/meta/placement_status", "label": "Browser module map"},
    ],
}

PATH_PREFIX: Dict[str, str] = {
    "windows": "post/shell/windows/",
    "linux": "post/shell/linux/",
    "macos": "post/shell/macos/",
    "browser": "post/browser/",
    "ssh": "post/",
    "php": "post/",
    "mysql": "post/",
}


def resolve_session_profile(session: Mapping[str, Any]) -> str:
    kind = str(session.get("kind") or "").lower()
    st = str(session.get("session_type") or "").lower()
    data = session.get("data") if isinstance(session.get("data"), dict) else {}
    platform = str(session.get("platform") or data.get("platform") or data.get("os") or "").lower()

    if kind == "browser" or st == "browser":
        return "browser"

    db_types = {"mysql", "postgresql", "redis", "mongodb", "mssql", "ldap", "elasticsearch"}
    if st in db_types:
        return st

    if st in {"php", "webshell", "http", "https"}:
        return "php"

    if st == "ssh" or "ssh" in st:
        return "linux" if "win" not in platform else "windows"

    if "win" in platform or st in {"winrm", "powershell", "mssql"}:
        return "windows"

    if st in {"meterpreter", "shell", "classic", "polling", "reverse_http_polling", "beacon"}:
        if "win" in platform:
            return "windows"
        return "linux"

    if "darwin" in platform or "macos" in platform:
        return "macos"

    if "linux" in platform or "unix" in platform:
        return "linux"

    return "generic"


def _path_matches_profile(path: str, profile: str) -> bool:
    prefix = PATH_PREFIX.get(profile)
    if prefix and path.startswith(prefix):
        return True
    if profile in PATH_PREFIX and path.startswith(f"post/shell/{profile}/"):
        return True
    if profile == "generic":
        return path.startswith("post/")
    return path.startswith("post/")


def _normalize_row(row: Mapping[str, Any], *, risk: str = "") -> Dict[str, Any]:
    tags = row.get("tags") or []
    if not isinstance(tags, list):
        tags = []
    return {
        "path": row.get("path") or "",
        "name": row.get("name") or row.get("path") or "",
        "description": _clip(str(row.get("description") or ""), 220),
        "platform": row.get("platform") or "",
        "tags": tags[:8],
        "risk": risk or _guess_risk(row),
        "pinned": bool(row.get("pinned")),
    }


def _guess_risk(row: Mapping[str, Any]) -> str:
    path = str(row.get("path") or "").lower()
    tags = " ".join(str(t) for t in (row.get("tags") or [])).lower()
    blob = f"{path} {tags}"
    if any(token in blob for token in ("hashdump", "dump_lsass", "exploit", "migrate", "persist")):
        return "intrusive"
    if "gather" in path or "enum" in path or "audit" in path:
        return "active"
    return "active"


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def list_post_modules_for_session(
    framework: Any,
    session: Mapping[str, Any],
    *,
    query: str = "",
    limit: int = 48,
) -> Dict[str, Any]:
    profile = resolve_session_profile(session)
    loader = getattr(framework, "module_loader", None)
    if loader is None:
        return {"ok": False, "error": "module_loader_unavailable", "profile": profile, "modules": []}

    rows: List[Dict[str, Any]] = []
    seen = set()

    for pin in PINNED_POST.get(profile, []):
        path = pin.get("path", "")
        if not path:
            continue
        if pin.get("optional"):
            try:
                mod = loader.load_module(path, framework=framework, load_only=True)
            except Exception:
                mod = None
            if mod is None:
                continue
        item = _normalize_row(
            {"path": path, "name": pin.get("label") or path, "description": "", "tags": []},
            risk=pin.get("risk") or "active",
        )
        item["pinned"] = True
        rows.append(item)
        seen.add(path)

    filters = ModuleSearchFilters(
        query=str(query or "").strip(),
        module_type="post",
        limit=max(limit, 80),
    )
    try:
        hits = loader.search_modules_db(filters=filters)
    except Exception:
        hits = []

    for hit in hits:
        path = str(hit.get("path") or "")
        if not path.startswith("post/") or path in seen:
            continue
        if not _path_matches_profile(path, profile):
            continue
        rows.append(_normalize_row(hit))
        seen.add(path)
        if len(rows) >= limit:
            break

    if not rows and profile == "generic":
        for hit in hits[:limit]:
            path = str(hit.get("path") or "")
            if path.startswith("post/") and path not in seen:
                rows.append(_normalize_row(hit))

    return {
        "ok": True,
        "profile": profile,
        "session_type": session.get("session_type"),
        "modules": rows[:limit],
        "count": len(rows[:limit]),
    }


_POST_JOBS: Dict[str, Dict[str, Any]] = {}
_POST_JOB_LOCK = threading.Lock()


def _job_snapshot(job: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in job.items() if k != "thread"}


def get_post_module_job(job_id: str) -> Optional[Dict[str, Any]]:
    with _POST_JOB_LOCK:
        job = _POST_JOBS.get(job_id)
        return dict(job) if job else None


def run_post_module_on_session(
    framework: Any,
    session_id: str,
    module_path: str,
    *,
    options: Optional[Mapping[str, Any]] = None,
    background: bool = False,
) -> Dict[str, Any]:
    from core.mission_board.session_bridge import session_detail_payload

    module_path = str(module_path or "").strip().lstrip("/")
    if not module_path.startswith("post/"):
        return {"ok": False, "error": "only_post_modules_allowed"}
    if not re.match(r"^post/[a-zA-Z0-9_./\-]+$", module_path):
        return {"ok": False, "error": "invalid_module_path"}

    detail = session_detail_payload(framework, session_id)
    if not detail.get("ok"):
        return {"ok": False, "error": detail.get("error") or "session_not_found"}

    loader = getattr(framework, "module_loader", None)
    if loader is None:
        return {"ok": False, "error": "module_loader_unavailable"}

    def _work() -> Dict[str, Any]:
        from core.framework.module_executor import ModuleExecutionRequest, ModuleExecutor

        try:
            module = loader.load_module(module_path, framework=framework, load_only=False)
        except Exception as exc:
            return {"ok": False, "error": f"load_failed: {exc}", "module_path": module_path}
        if module is None:
            return {"ok": False, "error": "module_not_found", "module_path": module_path}

        module.framework = framework
        framework.current_module = module
        for key, value in (options or {}).items():
            try:
                module.set_option(str(key), value)
            except Exception:
                pass
        try:
            module.set_option("session_id", session_id)
        except Exception:
            try:
                module.session_id = session_id
            except Exception:
                pass

        try:
            exec_result = ModuleExecutor.execute(
                framework,
                ModuleExecutionRequest(
                    module=module,
                    use_exploit_wrapper=False,
                    skip_scope_confirm=True,
                    collect_metrics=False,
                ),
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc), "module_path": module_path}
        finally:
            framework.current_module = None

        out = {
            "ok": bool(exec_result.success),
            "module_path": module_path,
            "status": "completed" if exec_result.success else "failed",
            "error": exec_result.error or "",
            "session_id": session_id,
        }
        if exec_result.evidence:
            out["evidence_hint"] = str(exec_result.evidence)[:500]
        if exec_result.finding:
            out["finding_hint"] = str(exec_result.finding)[:500]
        return out

    if not background:
        return _work()

    import uuid

    job_id = str(uuid.uuid4())
    job: Dict[str, Any] = {
        "id": job_id,
        "status": "running",
        "module_path": module_path,
        "session_id": session_id,
    }
    with _POST_JOB_LOCK:
        _POST_JOBS[job_id] = job

    def _runner() -> None:
        result = _work()
        with _POST_JOB_LOCK:
            job.update(result)
            job["status"] = "completed" if result.get("ok") else "failed"

    thread = threading.Thread(target=_runner, daemon=True)
    job["thread"] = thread
    thread.start()
    return {"ok": True, "job_id": job_id, "status": "running", "module_path": module_path}