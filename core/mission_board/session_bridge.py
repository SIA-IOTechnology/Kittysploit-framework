#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Session listing and remote command bridge for KittyMission UI."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional

from core.session_manager import _make_json_serializable


def _safe_host(session: Any) -> str:
    data = getattr(session, "data", None) or {}
    if not isinstance(data, dict):
        data = {}
    host = str(data.get("client_ip") or getattr(session, "host", "") or "")
    if host.startswith("Z0FBQUFBQ") or len(host) > 48:
        host = str(data.get("client_ip") or "(encrypted)")[:32]
    return host[:64]


def _standard_status(session: Any) -> str:
    data = getattr(session, "data", None) or {}
    if not isinstance(data, dict):
        data = {}
    transport = str(data.get("transport_state") or "").lower()
    pending = bool(data.get("pending_rebind") or data.get("durable"))
    stype = str(getattr(session, "session_type", "") or "").lower()
    if transport == "disconnected":
        if pending or stype in {"polling", "http_polling", "beacon"}:
            return "waiting"
        return "disconnected"
    return "active"


def _browser_status(row: Mapping[str, Any]) -> str:
    return "active" if row.get("active", True) else "inactive"


def _format_ts(value: Any) -> Optional[str]:
    try:
        ts = float(value or 0)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    return datetime.fromtimestamp(ts).isoformat()


def list_sessions_payload(framework: Any, *, session_ids: Optional[List[str]] = None) -> Dict[str, Any]:
    sm = getattr(framework, "session_manager", None)
    if sm is None:
        return {"ok": False, "error": "session_manager_unavailable", "sessions": []}

    want = {str(s).strip() for s in (session_ids or []) if str(s).strip()}
    filter_active = bool(want)
    rows: List[Dict[str, Any]] = []

    for session in sm.get_sessions():
        if filter_active and session.id not in want:
            continue
        data = session.data if isinstance(session.data, dict) else {}
        plat = str(data.get("platform") or data.get("os") or "")
        if not plat and str(getattr(session, "session_type", "")).lower() in {"winrm", "powershell", "mssql"}:
            plat = "windows"
        rows.append({
            "id": session.id,
            "kind": "standard",
            "host": _safe_host(session),
            "port": getattr(session, "port", None),
            "session_type": getattr(session, "session_type", "") or "unknown",
            "status": _standard_status(session),
            "implant_id": str(data.get("implant_id") or data.get("client_id") or "")[:64],
            "platform": plat[:80],
            "user": str(data.get("username") or data.get("user") or "")[:80],
            "module_path": str(data.get("module_path") or data.get("via_module") or "")[:200],
            "target": str(data.get("target") or "")[:200],
        })

    for browser in sm.get_browser_sessions():
        bid = str(browser.get("id") or "")
        if filter_active and bid not in want:
            continue
        rows.append({
            "id": bid,
            "kind": "browser",
            "host": str((browser.get("info") or {}).get("host") or "browser")[:64],
            "port": None,
            "session_type": "browser",
            "status": _browser_status(browser),
            "commands_executed": int(browser.get("commands_executed") or 0),
            "commands_sent": int(browser.get("commands_sent") or 0),
            "last_seen": _format_ts(browser.get("last_seen")),
        })

    rows.sort(key=lambda r: (0 if r.get("status") == "active" else 1, r.get("id") or ""))
    return {"ok": True, "sessions": rows, "count": len(rows)}


def session_detail_payload(framework: Any, session_id: str) -> Dict[str, Any]:
    sm = getattr(framework, "session_manager", None)
    if sm is None:
        return {"ok": False, "error": "session_manager_unavailable"}

    session_id = str(session_id or "").strip()
    if not session_id:
        return {"ok": False, "error": "session_id_required"}

    standard = sm.get_session(session_id)
    if standard is not None:
        data = _make_json_serializable(standard.data if isinstance(standard.data, dict) else {})
        meta = getattr(sm, "_session_metadata", {}) or {}
        created = meta.get(session_id) if isinstance(meta.get(session_id), dict) else {}
        plat = str(data.get("platform") or data.get("os") or "")
        return {
            "ok": True,
            "session": {
                "id": standard.id,
                "kind": "standard",
                "host": _safe_host(standard),
                "port": standard.port,
                "session_type": standard.session_type,
                "platform": plat,
                "status": _standard_status(standard),
                "data": data,
                "created_at": _format_ts(created.get("created_at")),
                "console_hint": f"sessions interact {standard.id}",
            },
        }

    browser = sm.get_browser_session(session_id)
    if browser is not None:
        info = _make_json_serializable(browser.get("info") or {})
        return {
            "ok": True,
            "session": {
                "id": session_id,
                "kind": "browser",
                "session_type": "browser",
                "status": _browser_status(browser),
                "commands_executed": int(browser.get("commands_executed") or 0),
                "commands_sent": int(browser.get("commands_sent") or 0),
                "first_seen": _format_ts(browser.get("first_seen")),
                "last_seen": _format_ts(browser.get("last_seen")),
                "info": info,
                "console_hint": f"sessions interact {session_id}",
            },
        }

    return {"ok": False, "error": "not_found", "session_id": session_id}


def run_browser_js(
    framework: Any,
    session_id: str,
    code: str,
    *,
    wait_seconds: float = 12.0,
) -> Dict[str, Any]:
    """Queue JavaScript on a browser_server hook and optionally wait for the poll response."""
    import time
    import uuid

    code = str(code or "").strip()
    session_id = str(session_id or "").strip()
    if not code or not session_id:
        return {"ok": False, "error": "session_id_and_code_required"}

    browser_server = getattr(framework, "browser_server", None)
    if browser_server is None or not getattr(browser_server, "is_running", lambda: False)():
        return {"ok": False, "error": "browser_server_not_running"}

    command_id = str(uuid.uuid4())
    command = {
        "type": "execute_js",
        "code": code,
        "id": command_id,
    }
    if not browser_server.send_command_to_session(session_id, command):
        return {"ok": False, "error": "browser_session_not_found_on_server"}

    if wait_seconds <= 0:
        return {
            "ok": True,
            "status": "queued",
            "output": "JavaScript queued. Result arrives on the next browser poll.",
        }

    deadline = time.time() + float(wait_seconds)
    while time.time() < deadline:
        response = browser_server.get_command_response(session_id, command_id)
        if response is not None:
            result = response.get("result")
            return {
                "ok": True,
                "status": "completed",
                "output": "" if result is None else str(result),
            }
        time.sleep(0.4)

    return {
        "ok": True,
        "status": "pending",
        "output": (
            f"JavaScript sent; no response within {int(wait_seconds)}s "
            "(page may be closed or polling is slow). Retry or open the hooked page."
        ),
    }


def run_remote_command(
    framework: Any,
    session_id: str,
    command: str,
    *,
    wait: bool = True,
    browser_wait_seconds: float = 12.0,
) -> Dict[str, Any]:
    command = str(command or "").strip()
    session_id = str(session_id or "").strip()
    if not session_id:
        return {"ok": False, "error": "session_id_required"}
    if not command:
        return {"ok": False, "error": "command_required"}
    if len(command) > 4000:
        return {"ok": False, "error": "command_too_long"}

    sm = getattr(framework, "session_manager", None)
    if sm is None:
        return {"ok": False, "error": "session_manager_unavailable"}

    if sm.get_browser_session(session_id):
        js = run_browser_js(
            framework,
            session_id,
            command,
            wait_seconds=browser_wait_seconds if wait else 0,
        )
        if not js.get("ok"):
            return js
        status = js.get("status", "completed")
        return {
            "ok": status != "failed",
            "output": str(js.get("output") or ""),
            "error": str(js.get("error") or ""),
            "status": status,
        }

    if sm.get_session(session_id) is None:
        return {"ok": False, "error": "not_found"}

    from core.session_job_manager import get_session_job_manager

    mgr = get_session_job_manager(framework)
    job = mgr.run_command_on_sessions([session_id], command, wait=bool(wait))
    result = job.results.get(session_id)
    if result is None:
        return {"ok": False, "error": "no_result", "job_id": job.id}
    ok = result.status == "completed"
    return {
        "ok": ok,
        "job_id": job.id,
        "status": result.status,
        "output": result.output,
        "error": result.error,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
    }


def kill_session_remote(framework: Any, session_id: str) -> Dict[str, Any]:
    session_id = str(session_id or "").strip()
    if not session_id:
        return {"ok": False, "error": "session_id_required"}
    if session_id.lower() == "all":
        return {"ok": False, "error": "kill_all_not_allowed_from_ui"}

    from core.session import Session
    from interfaces.command_system.builtin.sessions_command import SessionsCommand

    cmd = SessionsCommand(framework, Session(), None)
    ok = bool(cmd._kill_session(session_id))
    return {"ok": ok, "session_id": session_id, "killed": ok}


def attach_run_sessions(framework: Any, payload: Dict[str, Any], checkpoint_state: Mapping[str, Any]) -> Dict[str, Any]:
    """Add mission-linked session ids and summaries to a run snapshot."""
    ids = [str(s) for s in (checkpoint_state.get("new_sessions") or []) if str(s).strip()]
    payload["mission_session_ids"] = ids
    listed = list_sessions_payload(framework, session_ids=ids if ids else None)
    # When run has explicit new_sessions, filter; else show all active (operator context)
    if ids:
        summaries = listed.get("sessions") or []
        summaries = [row for row in summaries if row.get("id") in set(ids)]
        if not summaries:
            summaries = listed.get("sessions") or []
    else:
        summaries = listed.get("sessions") or []
    payload["sessions"] = summaries[:20]
    return payload