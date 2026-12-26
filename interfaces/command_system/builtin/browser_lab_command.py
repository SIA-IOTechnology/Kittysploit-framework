#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""KittyBrowser lab — headed Chromium for proxy capture, replay, and agents."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from interfaces.command_system.base_command import BaseCommand
from core.output_handler import print_error, print_info, print_status, print_success, print_warning
from core.browser_lab.kittyproxy_bridge import export_mission_bundle, open_url_in_lab
from core.browser_lab.mission_bundle import load_bundle, replay_urls as bundle_replay_urls
from core.browser_lab.proxy_resolve import resolve_proxy_url
from core.browser_lab.runtime import BrowserLabRuntime, get_lab_paths


def _workspace_name(framework) -> str:
    getter = getattr(framework, "get_current_workspace_name", None)
    if callable(getter):
        return str(getter() or "default")
    return str(getattr(framework, "current_workspace", "default") or "default")


def _runtime(framework) -> BrowserLabRuntime:
    if not hasattr(framework, "browser_lab_runtime") or framework.browser_lab_runtime is None:
        framework.browser_lab_runtime = BrowserLabRuntime()
    return framework.browser_lab_runtime


class BrowserLabCommand(BaseCommand):
    @property
    def name(self) -> str:
        return "browser_lab"

    @property
    def aliases(self) -> List[str]:
        return ["kittybrowser", "blab"]

    @property
    def description(self) -> str:
        return "Operator lab browser (Playwright) wired to KittyProxy — open, replay, mission bundles"

    @property
    def usage(self) -> str:
        return "browser_lab [open|stop|status|bundle|replay] ..."

    def execute(self, args: List[str], **kwargs) -> bool:
        parser = argparse.ArgumentParser(prog="browser_lab", add_help=False)
        sub = parser.add_subparsers(dest="action")

        open_p = sub.add_parser("open")
        open_p.add_argument("url", nargs="?", default="about:blank")
        open_p.add_argument("--no-proxy", action="store_true")
        open_p.add_argument("--proxy-host", default="127.0.0.1")
        open_p.add_argument("--proxy-port", type=int, default=8080)

        sub.add_parser("stop")
        sub.add_parser("status")

        bundle_p = sub.add_parser("bundle")
        bundle_sub = bundle_p.add_subparsers(dest="bundle_action")
        export_p = bundle_sub.add_parser("export")
        export_p.add_argument("-o", "--output", help="Bundle JSON path")
        export_p.add_argument("--label", default="")
        export_p.add_argument("--seed-url", default="")
        import_p = bundle_sub.add_parser("import")
        import_p.add_argument("path")
        import_p.add_argument("--open", action="store_true", help="Open lab after import")

        replay_p = sub.add_parser("replay")
        replay_p.add_argument("bundle_path")
        replay_p.add_argument("--strict", action="store_true", help="Only replay GET URLs")
        replay_p.add_argument("--no-proxy", action="store_true")
        replay_p.add_argument("--proxy-host", default="127.0.0.1")
        replay_p.add_argument("--proxy-port", type=int, default=8080)

        agent_p = sub.add_parser("agent", help="Run agent seeded from a mission bundle")
        agent_p.add_argument("bundle_path")
        agent_p.add_argument("target", nargs="?", default="")
        agent_p.add_argument("--open-lab", action="store_true")
        agent_p.add_argument("--plan-only", action="store_true")
        agent_p.add_argument("--llm-local", action="store_true")

        if not args or args[0] in ("-h", "--help", "help"):
            print_info(self._help_text())
            return True

        if args[0].startswith(("http://", "https://")):
            args = ["open", *args]

        try:
            ns = parser.parse_args(args)
        except SystemExit:
            return False

        if not ns.action:
            print_info(self._help_text())
            return True

        if ns.action == "open":
            return self._cmd_open(ns)
        if ns.action == "stop":
            return self._cmd_stop()
        if ns.action == "status":
            return self._cmd_status()
        if ns.action == "bundle":
            return self._cmd_bundle(ns)
        if ns.action == "replay":
            return self._cmd_replay(ns)
        if ns.action == "agent":
            return self._cmd_agent(ns)
        print_error(f"Unknown action: {ns.action}")
        return False

    def _help_text(self) -> str:
        return f"""
{self.description}

Usage:
  browser_lab open [url] [--no-proxy] [--proxy-host H] [--proxy-port P]
  browser_lab stop
  browser_lab status
  browser_lab bundle export [-o path.json] [--label NAME] [--seed-url URL]
  browser_lab bundle import <path.json> [--open]
  browser_lab replay <bundle.json> [--strict] [--no-proxy]
  browser_lab agent <bundle.json> [target] [--open-lab] [--plan-only] [--llm-local]

Aliases: kittybrowser, blab
From KittyProxy (same process): core.browser_lab.kittyproxy_bridge.open_url_in_lab(framework, url)

Requires: pip install playwright && playwright install chromium
Proxy: auto-starts KittyProxy on 127.0.0.1:8080 unless --no-proxy
Profile: ~/.kittysploit/agent/<workspace>/browser_lab/profile
"""

    def _cmd_open(self, ns) -> bool:
        url = (ns.url or "about:blank").strip()
        if url != "about:blank" and not url.startswith(("http://", "https://", "about:")):
            url = "https://" + url
        auto_proxy = not ns.no_proxy
        ok = open_url_in_lab(
            self.framework,
            url,
            auto_proxy=auto_proxy,
            proxy_host=ns.proxy_host,
            proxy_port=ns.proxy_port,
        )
        return ok

    def _cmd_stop(self) -> bool:
        runtime = _runtime(self.framework)
        if not runtime.is_running():
            print_info("Lab browser is not running")
            return True
        runtime.stop()
        print_success("Lab browser stopped")
        return True

    def _cmd_status(self) -> bool:
        runtime = _runtime(self.framework)
        paths = get_lab_paths(self.framework)
        proxy_url = resolve_proxy_url(self.framework, auto_start=False)
        print_status("KittyBrowser lab")
        print_info(f"Workspace: {_workspace_name(self.framework)}")
        print_info(f"Profile: {paths['profile']}")
        print_info(f"Running: {runtime.is_running()}")
        if runtime.current_url:
            print_info(f"Current URL: {runtime.current_url}")
        if proxy_url:
            print_info(f"KittyProxy: {proxy_url}")
        else:
            print_warning("KittyProxy not running (browser_lab open will auto-start by default)")
        return True

    def _cmd_bundle(self, ns) -> bool:
        if ns.bundle_action == "export":
            paths = get_lab_paths(self.framework)
            paths["bundles"].mkdir(parents=True, exist_ok=True)
            default_name = (
                f"mission_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
            )
            out = Path(ns.output) if ns.output else paths["bundles"] / default_name
            saved = export_mission_bundle(
                self.framework,
                str(out),
                label=ns.label or "",
                seed_url=ns.seed_url or "",
            )
            if not saved:
                print_error("Bundle export failed")
                return False
            print_success(f"Mission bundle saved: {saved}")
            return True

        if ns.bundle_action == "import":
            try:
                bundle = load_bundle(Path(ns.path))
            except Exception as exc:
                print_error(str(exc))
                return False
            print_success(f"Loaded bundle (workspace={bundle.get('workspace')!r})")
            print_info(f"Flows: {len(bundle.get('flows') or [])}  seed: {bundle.get('seed_url')}")
            if ns.open:
                seed = str(bundle.get("seed_url") or "about:blank")
                runtime = _runtime(self.framework)
                proxy_url = resolve_proxy_url(self.framework, auto_start=True)
                paths = get_lab_paths(self.framework)
                return runtime.start(
                    profile_dir=paths["profile"],
                    url=seed,
                    proxy_url=proxy_url,
                    storage_state=bundle.get("storage_state"),
                )
            return True

        print_error("Use: browser_lab bundle export|import")
        return False

    def _cmd_replay(self, ns) -> bool:
        try:
            bundle = load_bundle(Path(ns.bundle_path))
        except Exception as exc:
            print_error(str(exc))
            return False

        urls = bundle_replay_urls(bundle, strict=bool(ns.strict))
        if not urls:
            print_error("No URLs to replay in bundle")
            return False

        proxy_url = None
        if not ns.no_proxy:
            proxy_url = resolve_proxy_url(
                self.framework,
                auto_start=True,
                host=ns.proxy_host,
                port=ns.proxy_port,
            )

        paths = get_lab_paths(self.framework)
        runtime = _runtime(self.framework)
        if not runtime.start(
            profile_dir=paths["profile"],
            url="",
            proxy_url=proxy_url,
            storage_state=bundle.get("storage_state"),
        ):
            return False

        count = runtime.replay_urls(urls)
        print_success(f"Replayed {count}/{len(urls)} URL(s)")
        return True

    def _cmd_agent(self, ns) -> bool:
        from interfaces.command_system.builtin.agent_command import AgentCommand

        agent_args = ["--mission-bundle", str(ns.bundle_path)]
        if str(ns.target or "").strip():
            agent_args.append(str(ns.target).strip())
        if ns.open_lab:
            agent_args.append("--open-lab-browser")
        if ns.plan_only:
            agent_args.append("--plan-only")
        if ns.llm_local:
            agent_args.append("--llm-local")
        cmd = AgentCommand(self.framework, self.session, self.output_handler)
        return cmd.execute(agent_args)