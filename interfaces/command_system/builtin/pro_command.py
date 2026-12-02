#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""pro — KittySploit Pro team workspace (minimal UX)."""

from __future__ import annotations

import argparse
import getpass
from typing import List, Optional

from core.cloud_workspace.client import CloudApiError
from core.cloud_workspace.config import DEFAULT_PRO_API_URL
from core.cloud_workspace.service import CloudWorkspaceService
from core.output_handler import print_error, print_info, print_status, print_success, print_table, print_warning
from core.utils.exceptions import UserFacingCommandError
from interfaces.command_system.base_command import BaseCommand

_PRO_SUBCOMMANDS = frozenset(
    {
        "login",
        "logout",
        "link",
        "sync",
        "status",
        "unlink",
        "push",
        "pull",
        "audit",
        "watch",
        "configure",
        "help",
        "list",
        "seed-demo",
    }
)


def _looks_like_pro_help(word: str) -> bool:
    w = (word or "").lower().strip()
    if w in ("help", "-h", "--help", "h", "?"):
        return True
    return w.startswith("hel") and len(w) <= 6


class ProCommand(BaseCommand):
    @property
    def name(self) -> str:
        return "pro"

    @property
    def aliases(self) -> List[str]:
        return ["cloud"]

    @property
    def description(self) -> str:
        return "KittySploit Pro — team workspace sync"

    @property
    def usage(self) -> str:
        return "pro | pro login <key> | pro link | pro sync | pro help"

    def execute(self, args: List[str], **kwargs) -> bool:
        tokens = [str(a) for a in (args or []) if str(a).strip()]
        if tokens and _looks_like_pro_help(tokens[0]):
            print_info(self._help_text())
            return True
        if not tokens:
            return self._run_default()

        head = tokens[0].lower()
        if head not in _PRO_SUBCOMMANDS:
            print_error(f"Unknown: pro {tokens[0]} — try pro help")
            return False

        parser = argparse.ArgumentParser(prog="pro", add_help=False)
        sub = parser.add_subparsers(dest="action", required=False)

        login = sub.add_parser("login")
        login.add_argument("api_key", nargs="?", default=None)
        login.add_argument("--url", default=None)

        sub.add_parser("logout")

        link = sub.add_parser("link")
        link.add_argument("remote_ref", nargs="?", default=None, metavar="name|id")
        link.add_argument("--passphrase", default=None)
        link.add_argument("--name", default=None)
        link.add_argument("-d", "--description", default="")
        link.add_argument(
            "--switch",
            action="store_true",
            help="Change team engagement for this local workspace",
        )
        link.add_argument(
            "--reset-remote",
            action="store_true",
            help="Clear server encrypted snapshot first (local Pro API, operators)",
        )

        sync = sub.add_parser("sync")
        sync.add_argument("--pull", action="store_true")
        sync.add_argument(
            "--replace",
            action="store_true",
            help="Replace local hosts/vulns with team snapshot on pull",
        )
        sync.add_argument("--passphrase", default=None)

        seed_demo = sub.add_parser("seed-demo")
        seed_demo.add_argument("remote_ref", nargs="?", default="mvp-test", metavar="name")
        seed_demo.add_argument("--passphrase", default=None)

        sub.add_parser("status")
        sub.add_parser("list")
        sub.add_parser("unlink")

        push = sub.add_parser("push")
        push.add_argument("--passphrase", default=None)
        pull = sub.add_parser("pull")
        pull.add_argument("--passphrase", default=None)
        pull.add_argument("--apply", action="store_true")
        pull.add_argument(
            "--replace",
            action="store_true",
            help="Replace local workspace with team snapshot",
        )

        audit = sub.add_parser("audit")
        audit.add_argument("--limit", type=int, default=10)
        audit.add_argument("--remote", action="store_true")

        watch = sub.add_parser("watch")
        watch.add_argument("--pull", action="store_true", help="Auto pro sync --pull on snapshot")

        cfg = sub.add_parser("configure")
        cfg.add_argument("--url", default=DEFAULT_PRO_API_URL)
        cfg.add_argument("--api-key", required=True)

        sub.add_parser("help")

        try:
            parsed, _ = parser.parse_known_args(tokens)
        except SystemExit:
            print_error("Invalid pro arguments — try pro help")
            return False

        if not parsed.action:
            print_error(f"Unknown: pro {' '.join(tokens)} — try pro help")
            return False

        if parsed.action == "help":
            print_info(self._help_text())
            return True

        service = CloudWorkspaceService(self.framework)
        try:
            if parsed.action == "login":
                return self._do_login(service, parsed.api_key, parsed.url)
            if parsed.action == "logout":
                if service.logout():
                    self.framework.pro_session_active = False
                    self.framework.pro_link_active = False
                    print_success("Pro API key removed from encrypted storage")
                else:
                    print_warning("No stored Pro API key")
                return True
            if parsed.action == "configure":
                info = service.login(api_token=parsed.api_key, api_base_url=parsed.url)
                self.framework.pro_session_active = True
                print_success(f"Signed in as {info.get('actor')}")
                print_info("Next → pro link <name|id>")
                return True
            if parsed.action == "link":
                return self._do_link(service, parsed)
            if parsed.action == "status":
                return self._print_brief(service, include_hint=True)
            if parsed.action == "list":
                return self._do_list(service)
            if parsed.action == "unlink":
                out = service.unlink()
                if out.get("ok"):
                    self.framework.pro_link_active = False
                    print_success("Team link removed")
                    restored = out.get("restored_workspace")
                    if restored:
                        print_info(f"Switched to workspace « {restored} »")
                else:
                    print_warning("Nothing to unlink")
                return True
            if parsed.action == "sync":
                return self._do_sync(
                    service, parsed.passphrase, parsed.pull, parsed.replace
                )
            if parsed.action == "seed-demo":
                return self._do_seed_demo(service, parsed)
            if parsed.action == "push":
                out = service.push(passphrase=parsed.passphrase or self._prompt_secret())
                print_success(f"Uploaded (seq {out['seq']})")
                return True
            if parsed.action == "pull":
                out = service.pull(
                    passphrase=parsed.passphrase or self._prompt_secret(),
                    apply=parsed.apply,
                    replace=parsed.replace,
                )
                label = "Merged" if out.get("applied") else "Preview"
                print_success(f"{label}: {out['hosts']} hosts, {out['vulnerabilities']} vulns")
                return True
            if parsed.action == "audit":
                return self._do_audit(service, parsed.limit, parsed.remote)
            if parsed.action == "watch":
                return self._do_watch(service, parsed.pull)
        except CloudApiError as exc:
            print_error(str(exc))
            return False
        except RuntimeError as exc:
            print_error(str(exc))
            return False

        print_error("Unknown action")
        return False

    def _run_default(self) -> bool:
        service = CloudWorkspaceService(self.framework)
        state = service.lifecycle()
        if state == "ready":
            try:
                st = service.status()
                role = (st.get("link") or {}).get("role")
                pull = role == "viewer"
                return self._do_sync(service, None, pull=pull)
            except (CloudApiError, RuntimeError) as exc:
                print_error(str(exc))
                return self._print_brief(service, include_hint=True)
        return self._print_brief(service, include_hint=True)

    def _do_list(self, service: CloudWorkspaceService) -> bool:
        try:
            payload = service.list_team_workspaces()
        except CloudApiError as exc:
            if exc.status == 404:
                print_error(
                    "Pro API does not support list (404) — run kittyengage-server: "
                    "python -m engage --port 8791"
                )
            else:
                print_error(str(exc))
            return False
        except RuntimeError as exc:
            print_error(str(exc))
            return False
        rows = payload.get("workspaces") or []
        role = payload.get("role", "?")
        if not rows:
            print_info(f"No team workspaces for org {payload.get('org_id')} (role: {role})")
            print_info("Create one: pro link  (new engagement on this local workspace)")
            return True
        print_info(f"Team workspaces — {payload.get('actor')} ({role})")
        table = [
            [
                (w.get("name") or "?")[:28],
                (w.get("id") or "")[:12],
                str(w.get("seq") or "-"),
                (w.get("updated_by") or "-")[:12],
            ]
            for w in rows
        ]
        print_table(["name", "id", "seq", "last by"], table)
        print_info(
            "Join: pro link <name> → dedicated local workspace + team sync (passphrase required)"
        )
        return True

    def _print_brief(self, service: CloudWorkspaceService, *, include_hint: bool) -> bool:
        try:
            st = service.status()
        except RuntimeError:
            print_status("Pro: no workspace selected")
            if include_hint:
                print_info("Next → workspace switch <name>")
            return True

        state = st.get("lifecycle") or service.lifecycle()
        if state == "needs_login":
            print_status("Pro: not signed in")
        elif state == "needs_attach":
            link = st.get("link") or {}
            team = link.get("remote_name") or "?"
            print_status(f"Pro: signed in — attach team « {team} » (prompt still local)")
        elif state == "needs_link":
            print_status(f"Pro: « {st['local_workspace']} » — not on team")
        elif st.get("linked"):
            link = st["link"] or {}
            team = link.get("remote_name") or (link.get("remote_workspace_id") or "")[:12]
            print_status(
                f"Pro: local « {st['local_workspace']} » → team « {team} » "
                f"· {link.get('actor')} ({link.get('role')}) · seq {link.get('seq') or 0}"
            )
        else:
            print_status(f"Pro: {st['local_workspace']}")

        if include_hint:
            print_info(f"Next → {service.next_hint()}")
        return True

    def _do_login(
        self,
        service: CloudWorkspaceService,
        api_key: Optional[str],
        url: Optional[str],
    ) -> bool:
        token = (api_key or "").strip()
        if not token:
            token = getpass.getpass("Pro API key: ").strip()
        if not token:
            print_error("API key required")
            return False
        try:
            info = service.login(api_token=token, api_base_url=url)
        except RuntimeError as exc:
            print_error(str(exc))
            return False
        self.framework.pro_session_active = True
        print_success(f"Signed in as {info.get('actor')} ({info.get('role')})")
        print_info("API key stored encrypted in the database (service_secrets)")
        print_info("Next → pro list  ·  pro link <name>  (sync + blue prompt)")
        return True

    def _prompt_team_passphrase(self) -> str:
        return getpass.getpass("Team passphrase: ")

    def _raise_pro_user_error(self, exc: BaseException) -> None:
        msg = str(exc)
        low = msg.lower()
        if "invalid team passphrase" in low or "cannot decrypt" in low:
            raise UserFacingCommandError(
                "Team link cancelled — wrong team passphrase for the current team snapshot. "
                "If the team was set up before validation was enabled, retry with "
                "pro link --reset-remote <name> (local lab, operator), then link again."
            ) from exc
        if "passphrase required" in low:
            raise UserFacingCommandError(msg) from exc
        raise UserFacingCommandError(msg) from exc

    def _do_link(self, service: CloudWorkspaceService, parsed) -> bool:
        passphrase = (parsed.passphrase or self._prompt_team_passphrase()).strip()
        if not passphrase:
            raise UserFacingCommandError("Team passphrase required.")

        try:
            if parsed.reset_remote and not parsed.remote_ref:
                raise UserFacingCommandError("Usage: pro link --reset-remote <team>")
            link, mode, local_ws_action = service.link_workspace(
                passphrase=passphrase,
                remote_ref=parsed.remote_ref,
                create_name=parsed.name,
                description=parsed.description,
                force_switch=parsed.switch,
                reset_remote=parsed.reset_remote,
            )
        except (RuntimeError, ValueError) as exc:
            self._raise_pro_user_error(exc)
        if parsed.reset_remote:
            print_warning(f"Team snapshot reset on server for « {link.remote_name or parsed.remote_ref} »")
        self.framework.pro_link_active = True
        label = link.remote_name or link.local_workspace
        if local_ws_action == "created":
            print_success(
                f"Local workspace « {link.local_workspace} » created for team engagement"
            )
        elif local_ws_action == "switched":
            print_info(f"Switched to local workspace « {link.local_workspace} »")
        if mode == "reattached":
            print_success(f"Session attached to team [pro:{label}]")
        else:
            print_success(f"Team workspace ready — prompt [pro:{label}]")
        try:
            out = service.auto_sync_after_attach(mode=mode, passphrase=passphrase)
            if out:
                self._print_sync_result(out)
        except RuntimeError as exc:
            print_warning(f"Auto-sync skipped: {exc}")
        return True

    def _do_seed_demo(self, service: CloudWorkspaceService, parsed) -> bool:
        passphrase = (parsed.passphrase or self._prompt_team_passphrase()).strip()
        if not passphrase:
            raise UserFacingCommandError("Team passphrase required.")
        try:
            out = service.seed_remote_demo_team(parsed.remote_ref, passphrase=passphrase)
        except RuntimeError as exc:
            print_error(str(exc))
            return False
        print_success(
            f"Demo team snapshot on « {out.get('remote_name')} » "
            f"(seq {out['seq']}: {out['hosts']} hosts, {out['vulnerabilities']} vulns)"
        )
        print_info("Members: pro link <name>  then  host / vulns")
        return True

    def _print_sync_result(self, out: dict) -> None:
        if out.get("applied"):
            tag = "Replaced with team copy" if out.get("replaced") else "Synced from team"
            print_success(f"{tag}: {out.get('merge_stats')}")
            if (out.get("hosts") or 0) == 0:
                print_info(
                    "Team snapshot has no hosts yet — operator: pro seed-demo <team>, then pro sync --pull --replace"
                )
        elif "seq" in out:
            print_success(f"Synced with team (seq {out['seq']})")
        elif out.get("hosts") is not None:
            print_success(
                f"Team copy: {out['hosts']} hosts, {out['vulnerabilities']} vulns, {out['notes']} notes"
            )

    def _do_sync(
        self,
        service: CloudWorkspaceService,
        passphrase: Optional[str],
        pull: bool,
        replace: bool = False,
    ) -> bool:
        out = service.sync(passphrase=passphrase, pull=pull, replace=replace)
        self._print_sync_result(out)
        return True

    def _prompt_secret(self) -> str:
        if CloudWorkspaceService._session_passphrase:
            return CloudWorkspaceService._session_passphrase
        return self._prompt_team_passphrase()

    def _do_audit(self, service: CloudWorkspaceService, limit: int, remote: bool) -> bool:
        rows = service.audit_remote(limit) if remote else service.audit_local(limit)
        if not rows:
            print_info("No events")
            return True
        print_table(
            ["time", "who", "what"],
            [
                [
                    (r.get("timestamp") or "")[:16].replace("T", " "),
                    r.get("actor", ""),
                    r.get("event", ""),
                ]
                for r in rows
            ],
        )
        return True

    def _do_watch(self, service: CloudWorkspaceService, auto_pull: bool) -> bool:
        from core.cloud_workspace.config import load_link
        from core.cloud_workspace.realtime import watch_blocking

        ws = service._current_workspace()
        link = load_link(ws.name)
        if link is None:
            print_error("Not on a team workspace — run: pro link")
            return False

        print_info(f"Live on {link.remote_workspace_id[:8]}… (Ctrl+C to stop)")

        def on_event(msg: dict) -> None:
            kind = msg.get("type")
            if kind == "presence":
                print_info(f"{msg.get('actor')} {msg.get('action')} the session")
            elif kind == "snapshot":
                who = msg.get("updated_by", "?")
                seq = msg.get("seq", "?")
                print_success(f"Team update seq {seq} by {who}")
                if auto_pull:
                    try:
                        service.pull(apply=True)
                        print_success("Merged remote snapshot")
                    except Exception as exc:
                        print_warning(str(exc))

        try:
            watch_blocking(
                link.api_base_url,
                link.remote_workspace_id,
                service._api_token(),
                on_event,
            )
        except RuntimeError as exc:
            print_error(str(exc))
            return False
        return True

    def _help_text(self) -> str:
        return """KittySploit Pro — team workspace (encrypted)

  pro                 sync, or one-line status + next step
  pro login <key>     sign in — key stored encrypted (service_secrets)
  pro logout          remove stored API key
  pro list            engagements on the server
  pro link <name>     join or attach session → blue prompt
  pro link --switch   change team on this local workspace
  pro                 auto-sync with team (after link)
  pro watch           live updates (pro watch --pull to auto-merge)
  pro seed-demo [team]  lab: upload synthetic team hosts/vulns (operators)
  pro sync --pull --replace   refresh local DB from team only
  pro status · audit · unlink

Server: kittyengage-server/  ·  docs/kittyengage_mvp.md
"""