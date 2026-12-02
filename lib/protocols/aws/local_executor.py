#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local AWS command execution (operator workstation) for looted CI/CD keys."""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Dict, Optional


class LocalAwsExecutor:
    """Run AWS CLI or boto3 locally with explicit access keys (subclass to extend)."""

    def __init__(
        self,
        access_key_id: str,
        secret_access_key: str,
        *,
        session_token: str = "",
        region: str = "us-east-1",
    ):
        self.access_key_id = (access_key_id or "").strip()
        self.secret_access_key = secret_access_key or ""
        self.session_token = (session_token or "").strip()
        self.region = (region or "us-east-1").strip()

    def env(self) -> Dict[str, str]:
        env = os.environ.copy()
        env["AWS_ACCESS_KEY_ID"] = self.access_key_id
        env["AWS_SECRET_ACCESS_KEY"] = self.secret_access_key
        env["AWS_DEFAULT_REGION"] = self.region
        if self.session_token:
            env["AWS_SESSION_TOKEN"] = self.session_token
        return env

    def execute_command(self, command: str, timeout: int = 120) -> Dict[str, Any]:
        if not self.access_key_id or not self.secret_access_key:
            return {"output": "", "status": 1, "error": "AWS credentials not configured"}
        try:
            proc = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=max(10, int(timeout or 120)),
                env=self.env(),
            )
            output = (proc.stdout or "") + (proc.stderr or "")
            return {"output": output, "status": proc.returncode, "error": "" if proc.returncode == 0 else output[:500]}
        except subprocess.TimeoutExpired:
            return {"output": "", "status": 124, "error": "command timed out"}
        except Exception as exc:
            return {"output": "", "status": 1, "error": str(exc)}

    def caller_identity(self) -> Optional[Dict[str, Any]]:
        result = self.execute_command("aws sts get-caller-identity --output json")
        if result.get("status") != 0:
            return None
        try:
            return json.loads(result.get("output") or "{}")
        except json.JSONDecodeError:
            return None