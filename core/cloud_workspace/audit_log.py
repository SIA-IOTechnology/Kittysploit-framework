"""Append-only hash-chained audit for cloud workspace actions."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(record: Dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class CloudWorkspaceAuditLog:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.is_file():
            return "0" * 64
        last_line = ""
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return "0" * 64
        try:
            return json.loads(last_line).get("hash", "0" * 64)
        except json.JSONDecodeError:
            return "0" * 64

    def append(
        self,
        event: str,
        *,
        actor: str,
        workspace: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        prev_hash = self._last_hash()
        body = {
            "timestamp": _now_iso(),
            "workspace": workspace,
            "actor": actor,
            "event": event,
            "payload": payload or {},
            "prev_hash": prev_hash,
        }
        digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
        record = {**body, "hash": digest}
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def read(self, limit: int = 50) -> List[Dict[str, Any]]:
        if not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        out: List[Dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out


def audit_path_for_workspace(config_dir: Path, workspace_name: str) -> Path:
    return config_dir / "audit" / f"{workspace_name}.jsonl"