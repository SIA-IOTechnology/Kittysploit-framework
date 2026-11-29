#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Start and track agent missions from the mission board."""

from __future__ import annotations

import os
import re
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.mission_board.catalog import MissionCatalog, _read_json
from interfaces.command_system.builtin.agent.run_store import AgentPathService, AgentRunStore, atomic_write_json, new_run_id
from interfaces.command_system.builtin.agent.state import agent_state_checkpoint_dict


class MissionRunLauncher:
    """Background agent runs with run_dir manifests."""

    _lock = threading.Lock()
    _threads: Dict[str, threading.Thread] = {}

    def __init__(self, framework: Any) -> None:
        self.framework = framework

    def start(
        self,
        target: str,
        *,
        workspace: Optional[str] = None,
        goal: str = "",
        profile: str = "bug-bounty",
        safety_profile: str = "normal",
        approve_risk: Optional[List[str]] = None,
        dry_run: bool = False,
        plan_only: bool = False,
        resume: str = "",
        run_id: str = "",
        extra_args: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        target = str(target or "").strip()
        if not target and not resume:
            return {"ok": False, "error": "target_required"}

        ws = str(workspace or "").strip() or None
        if ws:
            wm = getattr(self.framework, "workspace_manager", None)
            if wm is not None and hasattr(wm, "switch_workspace"):
                try:
                    wm.switch_workspace(ws)
                except Exception:
                    pass
        catalog = MissionCatalog(self.framework)
        ws_name = ws or catalog.list_workspaces()[0] if catalog.list_workspaces() else "default"
        paths = catalog.workspace_paths(ws_name)
        rid = str(resume or run_id or new_run_id())
        run_dir = paths.run_dir(rid)
        run_dir.mkdir(parents=True, exist_ok=True)
        if resume:
            from core.mission_board.control import OPERATOR_STOP_FILE

            stop_file = run_dir / OPERATOR_STOP_FILE
            try:
                stop_file.unlink(missing_ok=True)
            except OSError:
                pass
        prior = _read_json(run_dir / "mission_manifest.json") if resume else {}
        manifest = {
            "run_id": rid,
            "target": target or str(prior.get("target") or ""),
            "goal": goal or prior.get("goal") or "recon",
            "profile": profile or prior.get("profile") or "bug-bounty",
            "safety_profile": safety_profile or prior.get("safety_profile") or "normal",
            "status": "queued",
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dry_run": dry_run,
            "plan_only": plan_only,
        }
        atomic_write_json(run_dir / "mission_manifest.json", manifest)

        args = self._build_argv(
            target,
            rid=rid,
            resume=resume,
            goal=goal,
            profile=profile,
            safety_profile=safety_profile,
            approve_risk=approve_risk or [],
            dry_run=dry_run,
            plan_only=plan_only,
            extra_args=extra_args or [],
        )
        from core.mission_board.llm_registry import active_llm_cli_args

        if not any(str(a).startswith("--llm-") for a in args):
            args.extend(active_llm_cli_args())
        if "--request-budget" not in args:
            # Board launches outlive short profile caps so the operator sees a real campaign.
            args.extend(["--request-budget", "400"])

        def _worker() -> None:
            manifest["status"] = "running"
            manifest["started_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            atomic_write_json(run_dir / "mission_manifest.json", manifest)
            log_path = run_dir / "console.log"
            restore_stdout = None
            restore_stderr = None
            handler = getattr(self.framework, "output_handler", None)
            ansi = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

            def _append(text: str) -> None:
                chunk = ansi.sub("", str(text or ""))
                if not chunk:
                    return
                try:
                    with log_path.open("a", encoding="utf-8", errors="replace") as handle:
                        handle.write(chunk)
                except OSError:
                    pass

            class _Tee:
                def __init__(self, stream):
                    self._stream = stream

                def write(self, data):
                    try:
                        self._stream.write(data)
                    except Exception:
                        pass
                    _append(data.decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else str(data))
                    return len(data) if isinstance(data, str) else 0

                def flush(self):
                    try:
                        self._stream.flush()
                    except Exception:
                        pass

                def isatty(self):
                    fn = getattr(self._stream, "isatty", None)
                    return bool(fn()) if callable(fn) else False

                def fileno(self):
                    return self._stream.fileno()

            if handler is not None and getattr(handler, "redirecting", False):
                handler.add_stdout_callback(_append)
                handler.add_stderr_callback(_append)
            else:
                restore_stdout = sys.stdout
                restore_stderr = sys.stderr
                sys.stdout = _Tee(sys.stdout)
                sys.stderr = _Tee(sys.stderr)
            llm_model = ""
            for index, arg in enumerate(args):
                if arg == "--llm-model" and index + 1 < len(args):
                    llm_model = str(args[index + 1])
            _append(
                f"[*] LLM connected: {llm_model}\n" if llm_model else "[*] LLM off — heuristic planner\n"
            )
            try:
                from core.output_handler import OutputHandler
                from interfaces.command_system.builtin.agent_command import AgentCommand

                from core.mission_board.llm_registry import active_llm_env, sync_model_router_env

                sync_model_router_env()
                for env_key, env_val in active_llm_env().items():
                    os.environ[str(env_key)] = str(env_val)
                cmd = AgentCommand(self.framework, None, OutputHandler())
                ok = cmd.execute(args)
                manifest["status"] = "completed" if ok else "failed"
                if not ok and not manifest.get("error"):
                    manifest["error"] = "Agent command exited unsuccessfully"
                    try:
                        ckpt = _read_json(run_dir / "checkpoint.json")
                        st = ckpt.get("state") if isinstance(ckpt.get("state"), dict) else {}
                        err = str(st.get("error") or st.get("campaign_stop_reason") or "").strip()
                        if err:
                            manifest["error"] = err[:500]
                    except Exception:
                        pass
            except Exception as exc:
                manifest["status"] = "failed"
                manifest["error"] = str(exc)[:500]
            finally:
                manifest["finished_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                atomic_write_json(run_dir / "mission_manifest.json", manifest)
                with self._lock:
                    self._threads.pop(rid, None)
                if handler is not None and getattr(handler, "redirecting", False):
                    handler.remove_stdout_callback(_append)
                    handler.remove_stderr_callback(_append)
                if restore_stdout is not None:
                    sys.stdout = restore_stdout
                if restore_stderr is not None:
                    sys.stderr = restore_stderr

        def _worker_safe() -> None:
            try:
                _worker()
            except Exception as exc:
                manifest["status"] = "failed"
                manifest["error"] = str(exc)[:500]
                manifest["finished_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                atomic_write_json(run_dir / "mission_manifest.json", manifest)
                with self._lock:
                    self._threads.pop(rid, None)

        thread = threading.Thread(target=_worker_safe, name=f"kittymission-{rid}", daemon=True)
        with self._lock:
            self._threads[rid] = thread
        thread.start()
        manifest["status"] = "running"
        return {"ok": True, "run_id": rid, "workspace": paths.workspace, "args": args, "manifest": manifest}

    @staticmethod
    def _build_argv(
        target: str,
        *,
        rid: str,
        resume: str,
        goal: str,
        profile: str,
        safety_profile: str,
        approve_risk: List[str],
        dry_run: bool,
        plan_only: bool,
        extra_args: List[str],
    ) -> List[str]:
        args: List[str] = []
        if resume:
            args.extend(["--resume", resume])
        else:
            args.append(target)
            args.extend(["--run-id", rid])
        if goal:
            args.extend(["--goal", goal])
        if profile:
            args.extend(["--profile", profile])
        if safety_profile:
            args.extend(["--safety-profile", safety_profile])
        for risk in approve_risk:
            args.extend(["--approve-risk", risk])
        if dry_run:
            args.append("--dry-run")
        if plan_only:
            args.append("--plan-only")
        args.extend(extra_args)
        return args

    def active_runs(self) -> List[str]:
        with self._lock:
            return [rid for rid, thread in self._threads.items() if thread.is_alive()]

    def is_active(self, run_id: str) -> bool:
        with self._lock:
            thread = self._threads.get(str(run_id or ""))
            return thread is not None and thread.is_alive()

    def stop(self, workspace: str, run_id: str, *, reason: str = "operator_stop") -> Dict[str, Any]:
        from core.mission_board.control import request_operator_stop

        return request_operator_stop(self.framework, workspace, run_id, reason=reason)

    def submit_flow_answer(self, run_id: str, answer: str) -> Dict[str, Any]:
        from interfaces.command_system.builtin.agent.agent_flow_control import (
            _load_state_from_run_checkpoint,
            submit_flow_input,
        )
        from interfaces.command_system.builtin.agent.run_store import AgentRunStore
        from interfaces.command_system.builtin.agent.state import agent_state_checkpoint_dict

        state = _load_state_from_run_checkpoint(run_id, self.framework)
        if state is None:
            return {"ok": False, "error": "checkpoint_not_found"}
        result = submit_flow_input(state, answer)
        paths = AgentPathService(self.framework)
        store = AgentRunStore(paths, run_id)
        store.save_checkpoint("mission_board", agent_state_checkpoint_dict(state))
        return {"ok": True, **result}