"""Shared types for KittyEngage cloud workspace MVP."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SYNC_MANIFEST_VERSION = 1


@dataclass(frozen=True)
class SyncPolicy:
    """What leaves the machine in encrypted blobs (defaults: no loot/creds)."""

    include_workspace_meta: bool = True
    include_hosts: bool = True
    include_vulnerabilities: bool = True
    include_notes: bool = True
    include_loot: bool = False
    include_vault: bool = False

    def to_dict(self) -> Dict[str, bool]:
        return asdict(self)


@dataclass
class CloudLinkConfig:
    """Per-local-workspace link to a remote encrypted engagement."""

    local_workspace: str
    remote_workspace_id: str
    api_base_url: str
    actor: str
    role: str  # owner | operator | viewer
    key_salt_b64: str
    created_at: str
    remote_name: str = ""
    last_sync_at: Optional[str] = None
    last_manifest_hash: Optional[str] = None
    seq: int = 0
    pre_local_workspace: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CloudLinkConfig":
        return cls(
            local_workspace=str(data["local_workspace"]),
            remote_workspace_id=str(data["remote_workspace_id"]),
            api_base_url=str(data["api_base_url"]).rstrip("/"),
            actor=str(data.get("actor") or "unknown"),
            role=str(data.get("role") or "viewer"),
            key_salt_b64=str(data["key_salt_b64"]),
            created_at=str(data.get("created_at") or ""),
            remote_name=str(data.get("remote_name") or ""),
            last_sync_at=data.get("last_sync_at"),
            last_manifest_hash=data.get("last_manifest_hash"),
            seq=int(data.get("seq") or 0),
            pre_local_workspace=data.get("pre_local_workspace") or None,
        )


@dataclass
class SyncManifest:
    """Cleartext snapshot before encryption (MVP objects only)."""

    version: int
    workspace: Dict[str, Any]
    hosts: List[Dict[str, Any]] = field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    notes: List[Dict[str, Any]] = field(default_factory=list)
    policy: Dict[str, bool] = field(default_factory=dict)
    exported_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)