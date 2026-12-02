"""Build sync manifests from the active workspace database."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TYPE_CHECKING

from core.cloud_workspace.types import SYNC_MANIFEST_VERSION, SyncManifest, SyncPolicy
from core.models.models import Host, Note, Vulnerability, Workspace

if TYPE_CHECKING:
    from sqlalchemy.orm import Session


def _iso(dt) -> Optional[str]:
    if dt is None:
        return None
    if hasattr(dt, "isoformat"):
        return dt.isoformat()
    return str(dt)


def export_workspace_manifest(
    session: "Session",
    workspace: Workspace,
    policy: Optional[SyncPolicy] = None,
) -> SyncManifest:
    policy = policy or SyncPolicy()
    ws_meta: Dict[str, Any] = {}
    if policy.include_workspace_meta:
        ws_meta = {
            "id": workspace.id,
            "name": workspace.name,
            "description": workspace.description,
            "created_at": _iso(workspace.created_at),
            "updated_at": _iso(workspace.updated_at),
        }

    hosts: List[Dict[str, Any]] = []
    if policy.include_hosts:
        rows = session.query(Host).filter(Host.workspace_id == workspace.id).all()
        hosts = [h.to_dict() for h in rows]

    notes: List[Dict[str, Any]] = []
    if policy.include_notes:
        rows = session.query(Note).filter(Note.workspace_id == workspace.id).all()
        notes = [n.to_dict() for n in rows]

    vulns: List[Dict[str, Any]] = []
    if policy.include_vulnerabilities:
        host_ids = [h.id for h in session.query(Host.id).filter(Host.workspace_id == workspace.id)]
        if host_ids:
            rows = (
                session.query(Vulnerability)
                .join(Vulnerability.hosts)
                .filter(Host.id.in_(host_ids))
                .distinct()
                .all()
            )
            for v in rows:
                item = v.to_dict()
                linked = [h for h in v.hosts if h.workspace_id == workspace.id]
                item["host_ids"] = [h.id for h in linked]
                item["host_addresses"] = [h.address for h in linked]
                vulns.append(item)

    manifest = SyncManifest(
        version=SYNC_MANIFEST_VERSION,
        workspace=ws_meta,
        hosts=hosts,
        vulnerabilities=vulns,
        notes=notes,
        policy=policy.to_dict(),
        exported_at=datetime.now(timezone.utc).isoformat(),
    )
    return manifest


def replace_manifest_into_workspace(
    session: "Session",
    workspace: Workspace,
    manifest: Dict[str, Any],
) -> Dict[str, int]:
    """Replace local workspace content with the team snapshot (pro attach / team pull)."""
    for host in session.query(Host).filter(Host.workspace_id == workspace.id).all():
        host.vulnerabilities = []
        session.delete(host)
    session.query(Note).filter(Note.workspace_id == workspace.id).delete(
        synchronize_session=False
    )
    session.flush()
    return merge_manifest_into_workspace(session, workspace, manifest)


def merge_manifest_into_workspace(
    session: "Session",
    workspace: Workspace,
    manifest: Dict[str, Any],
) -> Dict[str, int]:
    """Best-effort import on pull (hosts by address, vulns by name+cve)."""
    stats = {"hosts_upserted": 0, "notes_added": 0, "vulnerabilities_linked": 0}

    existing_hosts = {
        h.address: h
        for h in session.query(Host).filter(Host.workspace_id == workspace.id).all()
    }

    for raw in manifest.get("hosts") or []:
        address = (raw.get("address") or "").strip()
        if not address:
            continue
        host = existing_hosts.get(address)
        if host is None:
            host = Host(workspace_id=workspace.id, address=address)
            session.add(host)
            existing_hosts[address] = host
        for field in ("hostname", "os", "os_version", "mac", "status"):
            if raw.get(field) is not None:
                setattr(host, field, raw.get(field))
        stats["hosts_upserted"] += 1

    session.flush()

    address_to_host = {
        h.address: h
        for h in session.query(Host).filter(Host.workspace_id == workspace.id).all()
    }

    for raw in manifest.get("notes") or []:
        title = (raw.get("title") or "").strip()
        if not title:
            continue
        exists = (
            session.query(Note)
            .filter(Note.workspace_id == workspace.id, Note.title == title)
            .first()
        )
        if exists:
            continue
        note = Note(
            workspace_id=workspace.id,
            title=title,
            content=raw.get("content"),
            category=raw.get("category") or "general",
            host_id=raw.get("host_id"),
        )
        session.add(note)
        stats["notes_added"] += 1

    for raw in manifest.get("vulnerabilities") or []:
        name = (raw.get("name") or "").strip()
        if not name:
            continue
        cve = raw.get("cve")
        q = session.query(Vulnerability).filter(Vulnerability.name == name)
        if cve:
            q = q.filter(Vulnerability.cve == cve)
        vuln = q.first()
        if vuln is None:
            vuln = Vulnerability(
                name=name,
                description=raw.get("description"),
                cve=cve,
                cvss_score=raw.get("cvss_score"),
                risk_level=raw.get("risk_level") or "unknown",
                proof_of_concept=raw.get("proof_of_concept"),
                remediation=raw.get("remediation"),
                service_id=raw.get("service_id"),
            )
            session.add(vuln)
            session.flush()

        addresses = list(raw.get("host_addresses") or [])
        if not addresses and raw.get("host_ids"):
            for hid in raw.get("host_ids") or []:
                h = session.query(Host).filter(
                    Host.id == hid, Host.workspace_id == workspace.id
                ).first()
                if h:
                    addresses.append(h.address)
        for address in addresses:
            host = address_to_host.get(address)
            if host and vuln not in host.vulnerabilities:
                host.vulnerabilities.append(vuln)
                stats["vulnerabilities_linked"] += 1

    session.commit()
    return stats