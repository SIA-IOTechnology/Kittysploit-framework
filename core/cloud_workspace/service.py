"""Orchestration for KittyEngage B2B workspace MVP."""

from __future__ import annotations

import base64
import json
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, TYPE_CHECKING

from core.models.models import Workspace

from core.cloud_workspace.audit_log import CloudWorkspaceAuditLog, audit_path_for_workspace
from core.cloud_workspace.client import CloudApiError, CloudWorkspaceClient
from core.cloud_workspace.config import (
    DEFAULT_PRO_API_URL,
    dev_team_passphrase,
    effective_pro_api_url,
    cloud_config_dir,
    delete_link,
    is_local_pro_api,
    load_global_config,
    load_link,
    now_iso,
    save_global_config,
    save_link,
)
from core.cloud_workspace.pro_credentials import (
    clear_pro_credentials,
    get_pro_credentials,
    is_pro_logged_in,
    save_pro_credentials,
)
from core.cloud_workspace.crypto import (
    decrypt_manifest,
    decrypt_team_passphrase_verifier,
    derive_team_fernet,
    encrypt_manifest,
    encrypt_team_passphrase_verifier,
    manifest_digest,
    new_key_salt,
)
from core.cloud_workspace.demo_manifest import build_demo_team_manifest
from core.cloud_workspace.exporter import (
    export_workspace_manifest,
    merge_manifest_into_workspace,
    replace_manifest_into_workspace,
)
from core.cloud_workspace.types import CloudLinkConfig, SyncPolicy

if TYPE_CHECKING:
    from core.framework.framework import Framework  # noqa: F401


class CloudWorkspaceService:
    _session_passphrase: Optional[str] = None

    def __init__(self, framework) -> None:
        self.framework = framework

    def _session(self):
        dm = self.framework.db_manager
        return dm.get_session("default")

    def _current_workspace(self):
        wm = self.framework.workspace_manager
        ws = wm.get_current_workspace()
        if ws is None:
            raise RuntimeError("No active workspace. Use workspace switch first.")
        return ws

    @staticmethod
    def local_workspace_name_for_team(remote_name: str, remote_id: str) -> str:
        base = (remote_name or remote_id[:12] or "team").strip().lower()
        base = re.sub(r"[^a-z0-9_-]+", "-", base).strip("-")
        return base or "team"

    def _ensure_local_workspace_for_team(
        self,
        local_name: str,
        *,
        remote_name: str,
    ) -> str:
        """One local KittySploit workspace per team engagement (isolated from default)."""
        wm = self.framework.workspace_manager
        session = self._session()
        if not session:
            raise RuntimeError("Database session unavailable")
        row = session.query(Workspace).filter(Workspace.name == local_name).first()
        created = False
        if row is None:
            row = Workspace(
                name=local_name,
                description=f"KittyEngage team: {remote_name}",
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            session.add(row)
            session.commit()
            created = True
        current = wm.get_current_workspace()
        if current and current.name != local_name:
            self.framework.pro_return_workspace = current.name
        if not self.framework.set_workspace(local_name):
            raise RuntimeError(f"Could not switch to workspace {local_name!r}")
        return "created" if created else "switched"

    def remember_passphrase(self, value: str) -> None:
        value = (value or "").strip()
        if value:
            CloudWorkspaceService._session_passphrase = value

    def _passphrase(self, explicit: Optional[str], *, prompt: bool = False) -> str:
        if explicit:
            self.remember_passphrase(explicit)
            return explicit
        if CloudWorkspaceService._session_passphrase:
            return CloudWorkspaceService._session_passphrase
        env = (
            os.environ.get("KITTYSPLOIT_PRO_TEAM_SECRET")
            or os.environ.get("KITTYENGAGE_WORKSPACE_SECRET")
            or os.environ.get("KITTYSPLOIT_TEAM_SECRET")
        )
        if env:
            return env.strip()
        if prompt:
            import getpass

            value = getpass.getpass("Team passphrase: ")
            if not value:
                raise RuntimeError("Team passphrase required for this workspace.")
            self.remember_passphrase(value)
            return value
        raise RuntimeError("Team passphrase required (needed on pro link or set KITTYSPLOIT_PRO_TEAM_SECRET).")

    def _api_token(self, explicit: Optional[str] = None) -> str:
        if explicit:
            return explicit
        creds = get_pro_credentials(self.framework)
        token = creds.get("api_token")
        if not token:
            raise RuntimeError("API token required: pro login <key>")
        return str(token).strip()

    def _client(self, api_token: Optional[str] = None) -> CloudWorkspaceClient:
        creds = get_pro_credentials(self.framework)
        base = str(creds.get("api_base_url") or DEFAULT_PRO_API_URL).rstrip("/")
        return CloudWorkspaceClient(base, self._api_token(api_token))

    def _audit(self, workspace_name: str) -> CloudWorkspaceAuditLog:
        return CloudWorkspaceAuditLog(audit_path_for_workspace(cloud_config_dir(), workspace_name))

    def configure(self, *, api_base_url: str, api_token: str) -> Dict[str, Any]:
        return self.login(api_token=api_token, api_base_url=api_base_url)

    def login(
        self,
        *,
        api_token: str,
        api_base_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        base = (api_base_url or DEFAULT_PRO_API_URL).rstrip("/")
        client = CloudWorkspaceClient(base, api_token.strip())
        who = client.whoami()
        save_pro_credentials(
            self.framework,
            api_token=api_token,
            api_base_url=base,
            profile={"actor": str(who.get("actor") or ""), "role": str(who.get("role") or "")},
        )
        return {
            "api_base_url": base,
            "actor": who.get("actor"),
            "role": who.get("role"),
        }

    def logout(self) -> bool:
        creds = get_pro_credentials(self.framework, migrate=False)
        ok = clear_pro_credentials(self.framework)
        cfg = load_global_config()
        if cfg.get("api_token"):
            cfg.pop("api_token", None)
            save_global_config(cfg)
        CloudWorkspaceService._session_passphrase = None
        return ok or bool(creds.get("api_token"))

    def resolve_remote_ref(self, ref: str, *, api_token: Optional[str] = None) -> tuple[str, str]:
        """Map team name, id prefix, or full id → (remote_id, remote_name)."""
        token = (ref or "").strip()
        if not token:
            raise RuntimeError("Specify a team workspace: pro link <name|id> (see pro list)")
        client = self._client(api_token)
        items = list(client.list_workspaces().get("workspaces") or [])

        def pick(w: Dict[str, Any]) -> tuple[str, str]:
            return str(w["id"]), str(w.get("name") or w["id"])

        for w in items:
            if w.get("id") == token:
                return pick(w)

        by_prefix = [w for w in items if str(w.get("id", "")).startswith(token)]
        if len(by_prefix) == 1:
            return pick(by_prefix[0])
        if len(by_prefix) > 1:
            raise RuntimeError(f"Ambiguous id prefix {token!r} — use full id from pro list")

        by_name = [w for w in items if str(w.get("name", "")).lower() == token.lower()]
        if len(by_name) == 1:
            return pick(by_name[0])
        if len(by_name) > 1:
            raise RuntimeError(f"Multiple team workspaces named {token!r}")

        raise RuntimeError(f"No team workspace {token!r} — run pro list")

    @staticmethod
    def is_same_team_link(
        existing: CloudLinkConfig,
        ref: str,
        resolved_id: str,
        resolved_name: str,
    ) -> bool:
        if resolved_id == existing.remote_workspace_id:
            return True
        ref_l = (ref or "").strip().lower()
        ex_name = (existing.remote_name or "").strip().lower()
        res_name = (resolved_name or "").strip().lower()
        if ref_l and ex_name and ref_l == ex_name:
            return True
        if res_name and ex_name and res_name == ex_name:
            return True
        if ref and existing.remote_workspace_id.startswith(ref):
            return True
        return False

    def _resolve_team_salt_b64(
        self,
        client: CloudWorkspaceClient,
        remote_id: str,
        *,
        local_salt_b64: Optional[str] = None,
    ) -> str:
        try:
            meta = client.get_workspace(remote_id)
        except CloudApiError as exc:
            if exc.status == 404:
                meta = {}
            else:
                raise
        server_salt = meta.get("key_salt_b64")
        if server_salt:
            return str(server_salt)
        if local_salt_b64:
            return local_salt_b64
        if meta.get("has_snapshot"):
            raise RuntimeError(
                "Team encryption salt is not published yet. Ask a teammate to run pro sync, then retry."
            )
        return base64.b64encode(new_key_salt()).decode("ascii")

    def _discover_link_salts_for_remote(self, remote_id: str) -> List[str]:
        links_dir = cloud_config_dir() / "links"
        if not links_dir.is_dir():
            return []
        found: List[str] = []
        for path in links_dir.glob("*.json"):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    raw = json.load(handle)
                if str(raw.get("remote_workspace_id") or "") != remote_id:
                    continue
                salt = str(raw.get("key_salt_b64") or "").strip()
                if salt and salt not in found:
                    found.append(salt)
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                continue
        return found

    def _verify_team_passphrase(
        self,
        client: CloudWorkspaceClient,
        remote_id: str,
        salt_b64: str,
        passphrase: str,
        *,
        extra_salt_b64: Optional[List[str]] = None,
        allow_bootstrap: bool = False,
    ) -> str:
        try:
            meta = client.get_workspace(remote_id)
        except CloudApiError as exc:
            if exc.status == 404:
                meta = {}
            else:
                raise
        verifier = str(meta.get("passphrase_verifier") or "").strip()
        has_server_salt = bool(meta.get("key_salt_b64"))

        try:
            blob = client.get_blob(remote_id)
        except CloudApiError as exc:
            if exc.status == 404:
                blob = {}
            else:
                raise
        ciphertext = (blob.get("ciphertext") or "").strip()

        has_anchors = bool(verifier) or bool(ciphertext) or has_server_salt
        if not has_anchors:
            if allow_bootstrap:
                return salt_b64
            raise RuntimeError(
                "This team has no passphrase anchor on the server yet. "
                "An operator must run pro link --reset-remote <name> (local lab) once, "
                "or the team must pro sync before you can join."
            )

        if has_server_salt and not verifier and not ciphertext:
            raise RuntimeError(
                "Team crypto is incomplete on the server. Ask an operator to run pro sync, "
                "or pro link --reset-remote <team> on a local lab."
            )

        candidates: List[str] = []
        for item in [salt_b64, *(extra_salt_b64 or []), *self._discover_link_salts_for_remote(remote_id)]:
            item = (item or "").strip()
            if item and item not in candidates:
                candidates.append(item)

        last_exc: Optional[ValueError] = None
        for candidate in candidates:
            salt = base64.b64decode(candidate.encode("ascii"))
            fernet = derive_team_fernet(passphrase, salt)
            try:
                if verifier:
                    decrypt_team_passphrase_verifier(fernet, verifier)
                if ciphertext:
                    decrypt_manifest(fernet, ciphertext)
                elif not verifier:
                    raise ValueError("nothing to verify")
                return candidate
            except ValueError as exc:
                last_exc = exc
        raise RuntimeError(
            "Invalid team passphrase for this team workspace."
        ) from last_exc

    def clear_remote_team_snapshot(
        self,
        remote_ref: str,
        *,
        api_token: Optional[str] = None,
    ) -> str:
        cfg = load_global_config()
        if not is_local_pro_api(cfg):
            raise RuntimeError("--reset-remote is only available with a local Pro API (lab server).")
        client = self._client(api_token)
        who = client.whoami()
        if str(who.get("role") or "") not in ("owner", "operator"):
            raise RuntimeError("Operator role required to reset a team snapshot.")
        remote_id, remote_name = self.resolve_remote_ref(remote_ref, api_token=api_token)
        client.clear_remote_snapshot(remote_id)
        links_dir = cloud_config_dir() / "links"
        if links_dir.is_dir():
            for path in links_dir.glob("*.json"):
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        raw = json.load(handle)
                    if str(raw.get("remote_workspace_id") or "") == remote_id:
                        path.unlink(missing_ok=True)
                except OSError:
                    continue
        return remote_name

    def _publish_team_crypto(
        self,
        client: CloudWorkspaceClient,
        remote_id: str,
        salt_b64: str,
        passphrase: str,
        *,
        role: str,
    ) -> None:
        """Publish team salt + passphrase verifier so future links can reject wrong secrets."""
        if role not in ("owner", "operator"):
            return
        try:
            meta = client.get_workspace(remote_id)
        except CloudApiError:
            meta = {}
        need_salt = not meta.get("key_salt_b64")
        need_verifier = not meta.get("passphrase_verifier")
        if not need_salt and not need_verifier:
            return
        salt = base64.b64decode(salt_b64.encode("ascii"))
        fernet = derive_team_fernet(passphrase, salt)
        verifier = encrypt_team_passphrase_verifier(fernet)
        try:
            client.publish_team_crypto(
                remote_id,
                key_salt_b64=salt_b64 if need_salt else None,
                passphrase_verifier=verifier,
            )
        except CloudApiError:
            pass

    def _reattach_existing(
        self,
        existing: CloudLinkConfig,
        *,
        resolved_id: str,
        resolved_name: str,
        passphrase: Optional[str],
        api_token: Optional[str],
        ws_name: str,
        verified_salt_b64: Optional[str] = None,
    ) -> tuple[CloudLinkConfig, str]:
        passphrase = (passphrase or "").strip()
        if not passphrase:
            raise RuntimeError("Team passphrase required to attach to this team.")
        client = self._client(api_token)
        if verified_salt_b64:
            verified_salt = verified_salt_b64
        else:
            salt_b64 = self._resolve_team_salt_b64(
                client, resolved_id, local_salt_b64=existing.key_salt_b64
            )
            verified_salt = self._verify_team_passphrase(
                client,
                resolved_id,
                salt_b64,
                passphrase,
                extra_salt_b64=[existing.key_salt_b64],
            )
        existing.key_salt_b64 = verified_salt
        self.remember_passphrase(passphrase)
        who = client.whoami()
        existing.actor = str(who.get("actor") or existing.actor)
        existing.role = str(who.get("role") or existing.role)
        self._publish_team_crypto(
            client,
            resolved_id,
            verified_salt,
            passphrase,
            role=existing.role,
        )
        if resolved_name:
            existing.remote_name = resolved_name
        if resolved_id != existing.remote_workspace_id:
            existing.remote_workspace_id = resolved_id
        pre = getattr(self.framework, "pro_return_workspace", None)
        if pre and not existing.pre_local_workspace:
            existing.pre_local_workspace = pre
        save_link(existing)
        self._audit(ws_name).append(
            "pro_reattached",
            actor=existing.actor,
            workspace=ws_name,
            payload={"remote_workspace_id": resolved_id},
        )
        return existing, "reattached"

    def link_workspace(
        self,
        *,
        passphrase: Optional[str] = None,
        remote_id: Optional[str] = None,
        remote_ref: Optional[str] = None,
        create_name: Optional[str] = None,
        description: str = "",
        api_token: Optional[str] = None,
        force_switch: bool = False,
        reset_remote: bool = False,
    ) -> tuple[CloudLinkConfig, str, str]:
        """
        Returns (link_config, mode, local_workspace_action).
        mode: linked | reattached | switched
        local_workspace_action: created | switched | unchanged
        """
        client = self._client(api_token)
        ref = (remote_ref or remote_id or "").strip()
        passphrase = (passphrase or "").strip()
        if not passphrase:
            raise RuntimeError("Team passphrase required to attach to this team.")

        local_ws_action = "unchanged"
        resolved_id: Optional[str] = None
        resolved_name: Optional[str] = None
        preverified_salt: Optional[str] = None

        if ref:
            resolved_id, resolved_name = self.resolve_remote_ref(ref, api_token=api_token)
            if reset_remote:
                cleared_name = self.clear_remote_team_snapshot(ref, api_token=api_token)
                team_local = self.local_workspace_name_for_team(resolved_name, resolved_id)
                self._audit(team_local).append(
                    "pro_remote_snapshot_cleared",
                    actor="unknown",
                    workspace=team_local,
                    payload={"remote_name": cleared_name},
                )
            team_local = self.local_workspace_name_for_team(resolved_name, resolved_id)
            prior_link = load_link(team_local)
            local_salt = prior_link.key_salt_b64 if prior_link else None
            salt_probe = self._resolve_team_salt_b64(
                client, resolved_id, local_salt_b64=local_salt
            )
            preverified_salt = self._verify_team_passphrase(
                client,
                resolved_id,
                salt_probe,
                passphrase,
                extra_salt_b64=[local_salt] if local_salt else None,
                allow_bootstrap=reset_remote,
            )
            local_ws_action = self._ensure_local_workspace_for_team(
                team_local, remote_name=resolved_name
            )

        ws = self._current_workspace()
        existing = load_link(ws.name)

        if existing and not force_switch:
            if not ref:
                team = existing.remote_name or existing.remote_workspace_id[:12]
                raise RuntimeError(
                    f"Team « {team} » already configured for local « {ws.name} ». "
                    f"Run: pro link {team}  to activate this session"
                )
            if self.is_same_team_link(existing, ref, resolved_id, resolved_name):
                link, mode = self._reattach_existing(
                    existing,
                    resolved_id=resolved_id,
                    resolved_name=resolved_name,
                    passphrase=passphrase,
                    api_token=api_token,
                    ws_name=ws.name,
                    verified_salt_b64=preverified_salt,
                )
                return link, mode, local_ws_action
            team = existing.remote_name or existing.remote_workspace_id[:12]
            raise RuntimeError(
                f"Local « {ws.name} » is on team « {team} ». "
                f"Use: pro link --switch {ref!r}  or  pro unlink"
            )

        if existing and force_switch:
            self.unlink(restore_workspace=False)

        remote_name = (create_name or ws.name).strip()
        if ref:
            remote_id = resolved_id
            remote_name = resolved_name or remote_name
        else:
            if not create_name:
                create_name = ws.name
            created = client.create_remote_workspace(create_name, description)
            remote_id = created["id"]
            remote_name = str(created.get("name") or create_name or ws.name)

        if preverified_salt:
            verified_salt = preverified_salt
        else:
            salt_b64 = self._resolve_team_salt_b64(client, remote_id)
            verified_salt = self._verify_team_passphrase(
                client,
                remote_id,
                salt_b64,
                passphrase,
                allow_bootstrap=reset_remote,
            )
        salt = base64.b64decode(verified_salt.encode("ascii"))
        derive_team_fernet(passphrase, salt)
        who = client.whoami()
        role = str(who.get("role") or "viewer")
        self._publish_team_crypto(
            client, remote_id, verified_salt, passphrase, role=role
        )
        mode = "switched" if force_switch and existing else "linked"
        pre_ws = getattr(self.framework, "pro_return_workspace", None)
        if not pre_ws and existing:
            pre_ws = existing.pre_local_workspace
        link = CloudLinkConfig(
            local_workspace=ws.name,
            remote_workspace_id=remote_id,
            api_base_url=client.base_url,
            actor=str(who.get("actor") or "unknown"),
            role=role,
            key_salt_b64=verified_salt,
            created_at=now_iso(),
            remote_name=remote_name,
            pre_local_workspace=pre_ws,
        )
        save_link(link)
        self.remember_passphrase(passphrase)
        self._audit(ws.name).append(
            "pro_linked",
            actor=link.actor,
            workspace=ws.name,
            payload={"remote_workspace_id": remote_id, "role": link.role, "mode": mode},
        )
        return link, mode, local_ws_action

    def lifecycle(self) -> str:
        """needs_login | needs_link | needs_attach | ready."""
        try:
            wm = self.framework.workspace_manager
            if wm.get_current_workspace() is None:
                return "needs_workspace"
        except Exception:
            return "needs_workspace"
        if not is_pro_logged_in(self.framework):
            return "needs_login"
        ws = self._current_workspace()
        link = load_link(ws.name)
        if link is None:
            return "needs_link"
        if not getattr(self.framework, "pro_link_active", False):
            return "needs_attach"
        return "ready"

    def next_hint(self) -> str:
        state = self.lifecycle()
        if state == "needs_workspace":
            return "workspace switch <name>"
        if state == "needs_login":
            return "pro login <api-key>"
        if state == "needs_link":
            return "pro link <name|id>"
        if state == "needs_attach":
            link = load_link(self._current_workspace().name)
            team = (link.remote_name if link else "") or "<name>"
            return f"pro link {team}"
        return "pro"

    def list_team_workspaces(self) -> Dict[str, Any]:
        client = self._client()
        return client.list_workspaces()

    def status(self) -> Dict[str, Any]:
        ws = self._current_workspace()
        link = load_link(ws.name)
        creds = get_pro_credentials(self.framework)
        return {
            "local_workspace": ws.name,
            "linked": link is not None,
            "link": link.to_dict() if link else None,
            "api_base_url": creds.get("api_base_url"),
            "pro_signed_in": is_pro_logged_in(self.framework),
            "pro_credentials_source": creds.get("source"),
            "pro_credentials_in_db": creds.get("stored_in_db"),
            "pro_actor": creds.get("actor"),
            "pro_role": creds.get("role"),
            "lifecycle": self.lifecycle(),
        }

    def _workspace_to_restore_after_unlink(
        self,
        team_local: str,
        link: Optional[CloudLinkConfig],
    ) -> str:
        target = None
        if link and link.pre_local_workspace:
            target = link.pre_local_workspace.strip()
        if not target:
            target = getattr(self.framework, "pro_return_workspace", None)
        if not target or target == team_local:
            target = "default"
        return target

    def unlink(self, *, restore_workspace: bool = True) -> Dict[str, Any]:
        ws = self._current_workspace()
        link = load_link(ws.name)
        actor = link.actor if link else "unknown"
        ok = delete_link(ws.name)
        restored: Optional[str] = None
        if ok:
            self._audit(ws.name).append("pro_unlinked", actor=actor, workspace=ws.name)
            if restore_workspace:
                target = self._workspace_to_restore_after_unlink(ws.name, link)
                if self.framework.set_workspace(target):
                    restored = target
                    self.framework.pro_return_workspace = None
                else:
                    restored = ws.name
        return {"ok": ok, "restored_workspace": restored}

    def push(self, *, passphrase: Optional[str] = None) -> Dict[str, Any]:
        ws = self._current_workspace()
        link = load_link(ws.name)
        if link is None:
            raise RuntimeError("Workspace not on team — run: pro link")
        if link.role == "viewer":
            raise RuntimeError("Your role is viewer — cannot push encrypted snapshots.")

        session = self._session()
        if not session:
            raise RuntimeError("Database session unavailable")

        manifest = export_workspace_manifest(session, ws, SyncPolicy()).to_dict()
        digest = manifest_digest(manifest)
        salt = base64.b64decode(link.key_salt_b64.encode("ascii"))
        secret = self._passphrase(passphrase, prompt=passphrase is None)
        fernet = derive_team_fernet(secret, salt)
        ciphertext = encrypt_manifest(fernet, manifest)
        verifier = encrypt_team_passphrase_verifier(fernet)
        seq = link.seq + 1
        client = CloudWorkspaceClient(link.api_base_url, self._api_token())
        client.put_blob(
            link.remote_workspace_id,
            ciphertext=ciphertext,
            manifest_hash=digest,
            seq=seq,
            key_salt_b64=link.key_salt_b64,
            passphrase_verifier=verifier,
        )
        link.seq = seq
        link.last_sync_at = now_iso()
        link.last_manifest_hash = digest
        save_link(link)
        self._audit(ws.name).append(
            "pro_push",
            actor=link.actor,
            workspace=ws.name,
            payload={"manifest_hash": digest, "seq": seq, "hosts": len(manifest.get("hosts") or [])},
        )
        return {"manifest_hash": digest, "seq": seq, "remote_id": link.remote_workspace_id}

    def pull(
        self,
        *,
        passphrase: Optional[str] = None,
        apply: bool = False,
        replace: bool = False,
    ) -> Dict[str, Any]:
        ws = self._current_workspace()
        link = load_link(ws.name)
        if link is None:
            raise RuntimeError("Workspace not linked to Pro.")

        client = CloudWorkspaceClient(link.api_base_url, self._api_token())
        blob = client.get_blob(link.remote_workspace_id)
        ciphertext = blob.get("ciphertext")
        if not ciphertext:
            raise RuntimeError("Remote workspace has no encrypted snapshot yet.")

        salt = base64.b64decode(link.key_salt_b64.encode("ascii"))
        secret = self._passphrase(passphrase, prompt=passphrase is None)
        fernet = derive_team_fernet(secret, salt)
        manifest = decrypt_manifest(fernet, ciphertext)
        digest = manifest_digest(manifest)

        result: Dict[str, Any] = {
            "manifest_hash": digest,
            "hosts": len(manifest.get("hosts") or []),
            "vulnerabilities": len(manifest.get("vulnerabilities") or []),
            "notes": len(manifest.get("notes") or []),
            "exported_at": manifest.get("exported_at"),
            "applied": False,
        }

        if apply:
            session = self._session()
            if not session:
                raise RuntimeError("Database session unavailable")
            if replace:
                stats = replace_manifest_into_workspace(session, ws, manifest)
            else:
                stats = merge_manifest_into_workspace(session, ws, manifest)
            result["applied"] = True
            result["replaced"] = replace
            result["merge_stats"] = stats
            self._audit(ws.name).append(
                "pro_pull_apply",
                actor=link.actor,
                workspace=ws.name,
                payload={"manifest_hash": digest, **stats},
            )
        else:
            self._audit(ws.name).append(
                "pro_pull_preview",
                actor=link.actor,
                workspace=ws.name,
                payload={"manifest_hash": digest},
            )
        return result

    def audit_local(self, limit: int = 20) -> List[Dict[str, Any]]:
        ws = self._current_workspace()
        return self._audit(ws.name).read(limit)

    def audit_remote(self, limit: int = 20) -> List[Dict[str, Any]]:
        ws = self._current_workspace()
        link = load_link(ws.name)
        if link is None:
            raise RuntimeError("Workspace not linked to Pro.")
        client = CloudWorkspaceClient(link.api_base_url, self._api_token())
        return client.list_audit(link.remote_workspace_id, limit=limit)

    def _remote_snapshot_meta(self, link: CloudLinkConfig) -> Dict[str, Any]:
        client = CloudWorkspaceClient(link.api_base_url, self._api_token())
        try:
            return client.get_blob(link.remote_workspace_id) or {}
        except CloudApiError as exc:
            if exc.status == 404:
                return {}
            raise

    def _pull_apply_or_reseed_dev(
        self,
        *,
        passphrase: Optional[str] = None,
        replace: bool = False,
    ) -> Dict[str, Any]:
        try:
            return self.pull(passphrase=passphrase, apply=True, replace=replace)
        except ValueError as exc:
            raise RuntimeError("Invalid team passphrase — cannot decrypt team snapshot.") from exc
        except RuntimeError as exc:
            msg = str(exc).lower()
            if "no encrypted snapshot" not in msg and "no snapshot" not in msg:
                raise
            if dev_team_passphrase() is None:
                raise
            return self.push(passphrase=passphrase)

    def auto_sync_after_attach(
        self,
        *,
        mode: str,
        passphrase: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Run immediately after link / reattach (no manual pro sync)."""
        link = load_link(self._current_workspace().name)
        if link is None:
            return None
        remote = self._remote_snapshot_meta(link)
        has_remote = bool(remote.get("ciphertext"))

        replace_local = mode in ("linked", "reattached", "switched")
        if link.role == "viewer":
            if has_remote:
                return self._pull_apply_or_reseed_dev(
                    passphrase=passphrase, replace=replace_local
                )
            return None
        if not has_remote:
            return self.push(passphrase=passphrase)
        if replace_local:
            return self._pull_apply_or_reseed_dev(
                passphrase=passphrase, replace=True
            )
        return self.push(passphrase=passphrase)

    def seed_remote_demo_team(
        self,
        remote_ref: str,
        *,
        passphrase: str,
        api_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Upload synthetic lab hosts/vulns to a team workspace (local Pro API only)."""
        cfg = load_global_config()
        if not is_local_pro_api(cfg):
            raise RuntimeError("pro seed-demo is only available with a local KittyEngage lab server.")
        client = self._client(api_token)
        who = client.whoami()
        if str(who.get("role") or "") not in ("owner", "operator"):
            raise RuntimeError("Operator role required for seed-demo.")
        remote_id, remote_name = self.resolve_remote_ref(remote_ref, api_token=api_token)
        manifest = build_demo_team_manifest(team_name=str(remote_name or remote_ref))
        salt_b64 = self._resolve_team_salt_b64(client, remote_id)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        passphrase = passphrase.strip()
        fernet = derive_team_fernet(passphrase, salt)
        ciphertext = encrypt_manifest(fernet, manifest)
        digest = manifest_digest(manifest)
        verifier = encrypt_team_passphrase_verifier(fernet)
        try:
            blob = client.get_blob(remote_id)
            seq = int(blob.get("seq") or 0) + 1
        except CloudApiError:
            seq = 1
        client.put_blob(
            remote_id,
            ciphertext=ciphertext,
            manifest_hash=digest,
            seq=seq,
            key_salt_b64=salt_b64,
            passphrase_verifier=verifier,
        )
        client.publish_team_crypto(
            remote_id,
            key_salt_b64=salt_b64,
            passphrase_verifier=verifier,
        )
        return {
            "remote_id": remote_id,
            "remote_name": remote_name,
            "seq": seq,
            "hosts": len(manifest.get("hosts") or []),
            "vulnerabilities": len(manifest.get("vulnerabilities") or []),
        }

    def sync(
        self,
        *,
        passphrase: Optional[str] = None,
        pull: bool = False,
        replace: bool = False,
    ) -> Dict[str, Any]:
        """Team sync: viewers pull; operators pull-if-newer then push."""
        link = load_link(self._current_workspace().name)
        if link is None:
            raise RuntimeError("Workspace not on team yet — run: pro link")
        if pull or link.role == "viewer":
            return self._pull_apply_or_reseed_dev(passphrase=passphrase, replace=replace)

        remote = self._remote_snapshot_meta(link)
        remote_seq = int(remote.get("seq") or 0)
        if remote.get("ciphertext") and remote_seq > link.seq:
            self._pull_apply_or_reseed_dev(
                passphrase=passphrase, replace=replace
            )
            link = load_link(self._current_workspace().name)
        return self.push(passphrase=passphrase)