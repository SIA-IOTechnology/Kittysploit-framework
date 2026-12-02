"""Hook surface for future automatic sync (MVP: manual push/pull only)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class WorkspaceSyncAdapter(Protocol):
    """Called when workspace objects change (not wired in MVP)."""

    def on_object_changed(self, object_type: str, object_id: str, action: str) -> None:
        ...


class NoOpWorkspaceSyncAdapter:
    def on_object_changed(self, object_type: str, object_id: str, action: str) -> None:
        return None