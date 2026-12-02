#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from typing import Any, Dict, List, Optional

from core.output_handler import print_warning

from lib.protocols.aws.local_executor import LocalAwsExecutor

from .base_shell import BaseShell


class AwsLocalCommandShell(BaseShell):
    """Execute AWS CLI locally using keys stored on the BIND session."""

    def __init__(self, session_id: str, session_type: str = "aws", framework=None):
        super().__init__(session_id, session_type)
        self.framework = framework
        self.listener = None
        self.executor: Optional[LocalAwsExecutor] = None
        self.command_timeout = 120
        self._init_from_session()

    def _init_from_session(self):
        try:
            if not self.framework or not hasattr(self.framework, "session_manager"):
                return
            session = self.framework.session_manager.get_session(self.session_id)
            if not session:
                return
            session_data = session.data if hasattr(session, "data") else {}
            if hasattr(self.framework, "active_listeners"):
                for _lid, listener in self.framework.active_listeners.items():
                    if not hasattr(listener, "_session_connections"):
                        continue
                    conn = listener._session_connections.get(self.session_id)
                    if conn is None:
                        continue
                    if isinstance(conn, LocalAwsExecutor):
                        self.executor = conn
                    if hasattr(listener, "execute_command"):
                        self.listener = listener
                    if self.executor or self.listener:
                        return
            if session_data.get("local_aws"):
                self.executor = LocalAwsExecutor(
                    str(session_data.get("aws_access_key_id") or ""),
                    str(session_data.get("aws_secret_access_key") or ""),
                    session_token=str(session_data.get("aws_session_token") or ""),
                    region=str(session_data.get("aws_region") or "us-east-1"),
                )
        except Exception as exc:
            print_warning(f"AWS local shell init: {exc}")

    @property
    def shell_name(self) -> str:
        return "aws_local_command"

    @property
    def prompt_template(self) -> str:
        return "aws-local> "

    def get_prompt(self) -> str:
        return self.prompt_template

    def execute_command(self, command: str, **kwargs) -> Dict[str, Any]:
        if not command.strip():
            return {"output": "", "status": 0, "error": ""}
        self.add_to_history(command)
        try:
            if self.listener and hasattr(self.listener, "execute_command"):
                return self.listener.execute_command(command, timeout=self.command_timeout)
            if self.executor:
                return self.executor.execute_command(command, timeout=self.command_timeout)
            return {
                "output": "",
                "status": 1,
                "error": "Local AWS executor not available for this session",
            }
        except Exception as exc:
            return {"output": "", "status": 1, "error": str(exc)}

    def get_available_commands(self) -> List[str]:
        return ["help", "exit", "clear", "history"]

    def activate(self):
        super().activate()
        if not self.executor and not self.listener:
            self._init_from_session()