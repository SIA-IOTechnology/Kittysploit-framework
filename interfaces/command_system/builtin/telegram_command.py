#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Telegram remote control from the interactive KittySploit console."""

from __future__ import annotations

import argparse
import os
import time
from typing import Any, Dict, List, Optional

from interfaces.command_system.base_command import BaseCommand
from core.output_handler import print_error, print_info, print_success, print_warning
from interfaces.telegram_bot import TelegramBotService, start_telegram_service
from interfaces.telegram_config import (
    default_config_path,
    ensure_config_template,
    first_existing_config,
    load_settings,
    validate_bot_token,
)


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


class TelegramCommand(BaseCommand):
    @property
    def name(self) -> str:
        return "telegram"

    @property
    def aliases(self) -> List[str]:
        return ["tg"]

    @property
    def description(self) -> str:
        return "Remote control via Telegram bot (live console)"

    @property
    def usage(self) -> str:
        return (
            "telegram start|stop|status|config|doctor "
            "[--token TOKEN] [--chat-id ID] [--role viewer|operator] "
            "[--dangerous-consent] [--poll-timeout SEC]"
        )

    @property
    def help_text(self) -> str:
        return """
Control this KittySploit console from Telegram while it is running.

Subcommands:
    start     Start the bot (long polling, background thread)
    stop      Stop the bot
    status    Bot status
    config    Show config path and create a template if needed

Options (start):
    --token TOKEN             @BotFather token (else file / env)
    --chat-id ID              Authorized chat ID (repeatable; else telegram.toml)
    --role viewer|operator    Default viewer (read-mostly); operator for run/listen/exec
    --dangerous-consent       Same as --role operator (legacy)
    --poll-timeout SECONDS    Telegram long polling (1–50, default 50)

Config: ~/.kittysploit/telegram.toml
  bot_token, allowed_chat_ids, dangerous_consent

Environment variables:
  KITTYSPLOIT_TELEGRAM_BOT_TOKEN
  KITTYSPLOIT_TELEGRAM_ALLOWED_CHAT_IDS  (e.g. 12345,67890)
  KITTYSPLOIT_TELEGRAM_DANGEROUS_CONSENT=1

SSH persistence: run the console in tmux/screen, then `telegram start`,
or headless: python kittyconsole.py -q --telegram

Examples:
    telegram config
    telegram start --chat-id 123456789
    telegram --token TOKEN --chat-id 123456789   # same as telegram start …
    telegram start --dangerous-consent
    telegram status
        """

    def get_subcommands(self) -> List[str]:
        return ["start", "stop", "status", "config", "doctor", "help"]

    def execute(self, args: List[str], **kwargs) -> bool:
        if not args or args[0] in ("-h", "--help", "help"):
            self.show_help()
            return True

        # Shorthand: `telegram --token …` == `telegram start --token …`
        if args[0].startswith("-"):
            return self._start(args)

        sub = args[0].lower()
        rest = args[1:]
        if sub == "start":
            return self._start(rest)
        if sub == "stop":
            return self._stop()
        if sub == "status":
            return self._status()
        if sub == "config":
            return self._config()
        if sub == "doctor":
            return self._doctor(rest)
        print_error(f"Unknown subcommand: {sub}")
        print_info("Use: telegram start|stop|status|config|doctor|help")
        return False

    def _state(self) -> Optional[Dict[str, Any]]:
        return getattr(self.framework, "_telegram_console", None)

    def _set_state(self, state: Optional[Dict[str, Any]]) -> None:
        self.framework._telegram_console = state

    def _start(self, args: List[str]) -> bool:
        existing = self._state()
        if existing and existing.get("service") and existing["service"].running:
            print_warning("Telegram bot is already running in this console.")
            print_info("Use 'telegram status' or 'telegram stop' first.")
            return True

        parser = argparse.ArgumentParser(prog="telegram start", add_help=True)
        parser.add_argument("--token", default="", help="Bot token override")
        parser.add_argument(
            "--chat-id",
            action="append",
            type=int,
            dest="chat_ids",
            default=None,
            help="Authorized Telegram chat ID (repeatable)",
        )
        parser.add_argument(
            "--role",
            choices=("viewer", "operator"),
            default=None,
            help="viewer (default) or operator (run, listen, /exec, /kill)",
        )
        parser.add_argument(
            "--dangerous-consent",
            action="store_true",
            help="Alias for --role operator",
        )
        parser.add_argument("--poll-timeout", type=int, default=None)

        try:
            parsed = parser.parse_args(args)
        except SystemExit:
            return False

        dangerous = bool(parsed.dangerous_consent) or _env_truthy("KITTYSPLOIT_TELEGRAM_DANGEROUS_CONSENT")
        operator = None
        if parsed.role:
            operator = parsed.role == "operator"
        elif dangerous:
            operator = True
        settings = load_settings(
            bot_token=parsed.token,
            allowed_chat_ids=parsed.chat_ids,
            dangerous_consent=dangerous,
            operator=operator,
            poll_timeout=parsed.poll_timeout,
        )

        if not settings["bot_token"]:
            print_error("Missing bot token.")
            print_info(f"Edit {default_config_path()} or set KITTYSPLOIT_TELEGRAM_BOT_TOKEN.")
            print_info("Run: telegram config")
            return False
        token_err = validate_bot_token(settings["bot_token"])
        if token_err:
            print_error(token_err)
            print_info("In @BotFather, open your bot → API Token and copy the entire line (id:secret).")
            return False
        if not settings["allowed_chat_ids"]:
            print_error("No allowed_chat_ids configured.")
            print_info("Message your bot once, then add your chat_id in telegram.toml")
            print_info("or: telegram start --chat-id YOUR_ID")
            return False

        try:
            service = start_telegram_service(
                self.framework,
                bot_token=settings["bot_token"],
                allowed_chat_ids=settings["allowed_chat_ids"],
                dangerous_consent=settings["dangerous_consent"],
                operator=settings.get("operator"),
                poll_timeout=settings["poll_timeout"],
            )
        except ValueError as exc:
            print_error(str(exc))
            return False
        except Exception as exc:
            print_error(f"Unable to start Telegram bot: {exc}")
            return False

        state = {
            "service": service,
            "dangerous_consent": settings["dangerous_consent"],
            "allowed_chat_ids": list(settings["allowed_chat_ids"]),
            "started_at": time.time(),
        }
        self._set_state(state)
        print_success("Telegram bot started (long polling).")
        print_info(f"Authorized chat IDs: {', '.join(str(i) for i in settings['allowed_chat_ids'])}")
        print_info(f"Role: {settings.get('role', 'viewer')}")
        bot_user = getattr(service, "bot_username", None)
        if bot_user:
            print_info(f"Talk to @{bot_user} in Telegram (private chat). Send /ping to test.")
        else:
            print_info("Send /ping or /help to your bot from an authorized chat.")
        print_info(
            "To survive SSH disconnect: use tmux/screen or run "
            "`python kittyconsole.py -q --telegram` under tmux/systemd."
        )
        return True

    def _stop(self) -> bool:
        state = self._state()
        if not state or not state.get("service"):
            print_info("Telegram bot is not running in this console.")
            return True
        service: TelegramBotService = state["service"]
        service.stop()
        self._set_state(None)
        print_success("Telegram bot stopped.")
        return True

    def _status(self) -> bool:
        state = self._state()
        if not state or not state.get("service"):
            print_info("Telegram: not running.")
            print_info("Start with: telegram start")
            settings = load_settings()
            print_info(f"Config file: {settings['config_path']}")
            return True

        service: TelegramBotService = state["service"]
        running = service.running
        print_info(f"Telegram running: {'yes' if running else 'no'}")
        print_info(f"  chat ids   : {', '.join(str(i) for i in sorted(service.allowed_chat_ids))}")
        print_info(f"  role       : {service._remote.role_label()}")
        if state.get("started_at"):
            print_info(f"  uptime     : {int(time.time() - float(state['started_at']))}s")
        if service.last_error:
            print_warning(f"  last error : {service.last_error}")
        thread = state.get("service") and getattr(service, "_thread", None)
        print_info(f"  poll thread: {'alive' if thread and thread.is_alive() else 'dead'}")
        print_info(f"  handled    : {getattr(service, 'messages_handled', 0)} message(s)")
        if service.bot_username:
            print_info(f"  bot        : @{service.bot_username}")
        return True

    def _doctor(self, args: List[str]) -> bool:
        settings = load_settings()
        if not settings["bot_token"]:
            print_error("bot_token is missing.")
            print_info("Run: telegram config")
            return False
        token_err = validate_bot_token(settings["bot_token"])
        if token_err:
            print_error(token_err)
            print_info("HTTP 404 on getMe usually means a truncated token (secret only, no 123456789: prefix).")
            return False
        try:
            from interfaces.telegram_bot import TelegramBotService

            probe_service = TelegramBotService(self.framework, bot_token=settings["bot_token"])
            info = probe_service.probe()
        except Exception as exc:
            err = str(exc)
            print_error(f"Telegram API unreachable or invalid token: {exc}")
            if "404" in err:
                print_info("404 Not Found: token revoked, wrong, or incomplete — regenerate in @BotFather.")
            print_info("Check network access to api.telegram.org and token from @BotFather.")
            return False

        print_success("Telegram API OK")
        uname = info.get("username")
        if uname:
            print_info(f"Bot: @{uname} (id {info.get('id')})")
        if info.get("webhook_url"):
            print_warning(f"Webhook was set: {info['webhook_url']} (cleared on telegram start)")
        else:
            print_info("Webhook: none (polling mode OK)")
        print_info(f"Pending updates: {info.get('pending_update_count')}")
        print_info(f"Configured allowed_chat_ids: {settings['allowed_chat_ids'] or '(none)'}")

        state = self._state()
        if state and state.get("service"):
            svc = state["service"]
            print_info(f"Console bot running: {'yes' if svc.running else 'no'}")
            if svc.last_error:
                print_warning(f"Last error: {svc.last_error}")
        else:
            print_info("Console bot running: no (run telegram start)")
        return True

    def _config(self) -> bool:
        path = ensure_config_template()
        existing = first_existing_config()
        print_success(f"Telegram config template: {path}")
        if existing and existing != path:
            print_info(f"Active config: {existing}")
        settings = load_settings()
        masked = "(set)" if settings["bot_token"] else "(missing)"
        print_info(f"bot_token: {masked}")
        print_info(
            "allowed_chat_ids: "
            + (", ".join(str(i) for i in settings["allowed_chat_ids"]) or "(empty — add before start)")
        )
        print_info("")
        print_info("1. Create a bot with @BotFather and paste the token in telegram.toml")
        print_info("2. Start: telegram start (omit --chat-id if already in the file)")
        print_info("3. Send /start to the bot; if unauthorized, the reply includes your chat_id")
        return True