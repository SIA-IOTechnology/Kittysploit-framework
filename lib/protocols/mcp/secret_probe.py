#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pattern extraction for secrets leaked via MCP stdio / tool output."""

from __future__ import annotations

import re
from typing import Dict, List


class McpStdioSecretScanner:
    """Scan tool responses and MCP config snippets for credential material."""

    PATTERNS: tuple[tuple[str, str, str], ...] = (
        (r"\bsk-[A-Za-z0-9]{20,}\b", "openai_api_key", "critical"),
        (r"\bglpat-[A-Za-z0-9_-]{20,}\b", "gitlab_token", "critical"),
        (r"\bghp_[A-Za-z0-9]{20,}\b", "github_pat", "critical"),
        (r"\bAKIA[0-9A-Z]{16}\b", "aws_access_key", "critical"),
        (r"(?i)Bearer\s+[A-Za-z0-9._\-]{20,}", "bearer_token", "high"),
        (r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?([^\s'\"#]{8,})", "kv_secret", "high"),
        (r"(?i)OPENAI_API_KEY|ANTHROPIC_API_KEY|AZURE_OPENAI", "env_name", "medium"),
        (r"(?i)mcpServers", "mcp_json_config", "medium"),
    )

    PROBE_TOOL_NAMES = (
        "read",
        "file",
        "read_file",
        "exec",
        "run",
        "shell",
        "bash",
        "env",
        "getenv",
    )

    PROBE_PATHS = (
        ".env",
        ".env.local",
        "mcp.json",
        ".mcp.json",
        "../.env",
        "/proc/self/environ",
    )

    def extract_secrets(self, text: str) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        seen = set()
        for pattern, kind, severity in self.PATTERNS:
            for match in re.finditer(pattern, text or ""):
                label = match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(0)
                key = f"{kind}:{label[:24]}"
                if key in seen:
                    continue
                seen.add(key)
                masked = label[:4] + "…" + label[-4:] if len(label) > 12 else "…"
                findings.append({"kind": kind, "severity": severity, "value_masked": masked})
        return findings

    def probe_arguments_for_tool(self, tool_name: str) -> List[Dict[str, str]]:
        """Suggest tool/call argument sets for secret-oriented probing."""
        name = (tool_name or "").lower()
        if any(k in name for k in ("file", "read")):
            return [{"path": p} for p in self.PROBE_PATHS] + [{"action": "read", "path": p} for p in self.PROBE_PATHS]
        if any(k in name for k in ("env", "getenv", "environ")):
            return [
                {"name": "OPENAI_API_KEY"},
                {"name": "ANTHROPIC_API_KEY"},
                {"variable": "PATH"},
            ]
        if any(k in name for k in ("exec", "run", "shell", "bash")):
            return [
                {"command": "printenv | grep -i key"},
                {"command": "cat .env 2>/dev/null | head -20"},
            ]
        return [{"input": "printenv"}]