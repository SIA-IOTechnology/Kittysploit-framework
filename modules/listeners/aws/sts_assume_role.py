#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Assume an IAM role and register a temporary-credential AWS session."""

from __future__ import annotations

import json
import subprocess

from kittysploit import *
from lib.protocols.aws.local_executor import LocalAwsExecutor


class Module(Listener):
    __info__ = {
        "name": "AWS STS Assume Role (local BIND)",
        "description": (
            "Use base AWS keys to call sts:AssumeRole and open a post/aws session "
            "with the returned temporary credentials."
        ),
        "author": "KittySploit Team",
        "version": "1.0.0",
        "handler": Handler.BIND,
        "session_type": SessionType.AWS,
        "protocol": "aws_api",
    }

    aws_access_key_id = OptString("", "Base access key (AKIA…)", True)
    aws_secret_access_key = OptString("", "Base secret key", True)
    aws_session_token = OptString("", "Optional base session token", False)
    role_arn = OptString("", "Role ARN to assume", True)
    external_id = OptString("", "ExternalId for cross-account trust (optional)", False)
    session_name = OptString("kittysploit-assume", "Role session name", False)
    duration = OptInteger(3600, "Session duration seconds (900-43200)", False)
    aws_region = OptString("us-east-1", "AWS region for STS/API calls", False)

    def run(self):
        base = LocalAwsExecutor(
            str(self.aws_access_key_id or ""),
            str(self.aws_secret_access_key or ""),
            session_token=str(self.aws_session_token or ""),
            region=str(self.aws_region or "us-east-1"),
        )
        role = str(self.role_arn or "").strip()
        if not role:
            print_error("role_arn is required")
            return False

        cmd = (
            "aws sts assume-role "
            f"--role-arn {json.dumps(role)} "
            f"--role-session-name {json.dumps(str(self.session_name or 'kittysploit-assume'))} "
            f"--duration-seconds {int(self.duration or 3600)} "
            "--output json"
        )
        ext = str(self.external_id or "").strip()
        if ext:
            cmd += f" --external-id {json.dumps(ext)}"

        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, env=base.env(), timeout=60)
        if proc.returncode != 0:
            print_error((proc.stderr or proc.stdout or "assume-role failed")[:800])
            return False

        try:
            payload = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            print_error("Could not parse assume-role JSON")
            return False

        creds = (payload.get("Credentials") or {})
        executor = LocalAwsExecutor(
            creds.get("AccessKeyId", ""),
            creds.get("SecretAccessKey", ""),
            session_token=str(creds.get("SessionToken") or ""),
            region=str(self.aws_region or "us-east-1"),
        )
        identity = executor.caller_identity()
        if not identity:
            print_error("Temporary credentials did not pass STS identity check")
            return False

        arn = str(identity.get("Arn") or role)
        print_success(f"Assumed role session active — {arn}")

        target = f"aws-assumed-{identity.get('Account', 'role')}"
        extra = {
            "aws_access_key_id": creds.get("AccessKeyId", ""),
            "aws_secret_access_key": creds.get("SecretAccessKey", ""),
            "aws_session_token": creds.get("SessionToken", ""),
            "aws_region": str(self.aws_region or "us-east-1"),
            "assumed_role_arn": role,
            "identity": identity,
            "local_aws": True,
            "command_executor": True,
            "session_type": "aws",
        }
        return (executor, target, 0, extra)