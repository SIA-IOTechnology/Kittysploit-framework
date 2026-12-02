#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Telegram Bot API long-polling bridge to the live KittySploit console."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict, List, Optional, Set

import requests

from interfaces.telegram_config import load_settings
from interfaces.telegram_remote import TelegramRemoteExecutor, normalize_console_line
from interfaces.telegram_services import SERVICE_DEFS, resolve_callback
from interfaces.telegram_keyboards import (
    BTN_MENU,
    BTN_SERVICES,
    BTN_SESSIONS,
    BTN_STATUS,
    BTN_UNFOCUS,
    focus_reply_keyboard,
    main_reply_keyboard,
)
from interfaces.telegram_sessions_ui import (
    fetch_session_rows,
    format_sessions_text,
    parse_session_callback,
    preset_command,
    session_menu_keyboard,
    session_menu_title,
    sessions_list_keyboard,
)

logger = logging.getLogger(__name__)

TELEGRAM_MSG_LIMIT = 4096


def _chunk_text(text: str, limit: int = TELEGRAM_MSG_LIMIT) -> List[str]:
    value = (text or "").strip()
    if not value:
        return []
    if len(value) <= limit:
        return [value]
    chunks: List[str] = []
    while value:
        chunks.append(value[:limit])
        value = value[limit:]
    return chunks


class TelegramBotService:
    """Background getUpdates loop with viewer/operator remote control."""

    def __init__(
        self,
        framework,
        *,
        bot_token: str = "",
        allowed_chat_ids: Optional[List[int]] = None,
        dangerous_consent: bool = False,
        operator: Optional[bool] = None,
        poll_timeout: int = 50,
    ) -> None:
        self.framework = framework
        self.settings = load_settings(
            bot_token=bot_token,
            allowed_chat_ids=allowed_chat_ids,
            dangerous_consent=dangerous_consent,
            poll_timeout=poll_timeout,
        )
        self.bot_token = self.settings["bot_token"]
        self.allowed_chat_ids: Set[int] = set(self.settings["allowed_chat_ids"])
        if operator is None:
            operator = bool(dangerous_consent) or bool(self.settings.get("operator"))
        self.operator = bool(operator)
        self.dangerous_consent = self.operator
        self.poll_timeout = int(self.settings["poll_timeout"])
        self._remote = TelegramRemoteExecutor(framework, operator=self.operator)
        self.running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._offset = 0
        self._notified_unknown: Set[int] = set()
        self.started_at: Optional[float] = None
        self.last_error: Optional[str] = None
        self.bot_username: Optional[str] = None
        self.messages_handled = 0
        self._session_rows: Dict[int, List[Dict[str, Any]]] = {}
        self._session_pages: Dict[int, int] = {}
        self._pending_exec: Dict[int, Dict[str, Any]] = {}
        self._focus: Dict[int, Dict[str, Any]] = {}

    def _api(self, method: str, *, http_timeout: float = 60.0, **payload: Any) -> Dict[str, Any]:
        url = f"https://api.telegram.org/bot{self.bot_token}/{method}"
        try:
            response = requests.post(url, json=payload, timeout=http_timeout)
            response.raise_for_status()
            data = response.json()
            if not data.get("ok"):
                raise RuntimeError(data.get("description") or "Telegram API error")
            return data
        except requests.RequestException as exc:
            raise RuntimeError(str(exc)) from exc

    def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        parse_mode: Optional[str] = None,
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not self.running and not self.bot_token:
            return
        for chunk in _chunk_text(text):
            payload: Dict[str, Any] = {"chat_id": chat_id, "text": chunk}
            if parse_mode:
                payload["parse_mode"] = parse_mode
            if reply_markup:
                payload["reply_markup"] = reply_markup
            try:
                self._api("sendMessage", http_timeout=30.0, **payload)
            except RuntimeError as exc:
                logger.warning("Telegram sendMessage failed: %s", exc)
                self.last_error = f"sendMessage: {exc}"
            if reply_markup:
                reply_markup = None

    def answer_callback(self, callback_id: str, text: str = "") -> None:
        try:
            self._api(
                "answerCallbackQuery",
                http_timeout=15.0,
                callback_query_id=callback_id,
                text=text[:180] if text else "",
            )
        except RuntimeError as exc:
            logger.warning("answerCallbackQuery failed: %s", exc)

    @staticmethod
    def _command_name(text: str) -> str:
        token = (text or "").split()[0].lower()
        if "@" in token:
            token = token.split("@", 1)[0]
        return token

    def probe(self) -> Dict[str, Any]:
        me = self._api("getMe", http_timeout=20.0).get("result") or {}
        webhook = self._api("getWebhookInfo", http_timeout=20.0).get("result") or {}
        return {
            "ok": True,
            "username": me.get("username"),
            "id": me.get("id"),
            "webhook_url": webhook.get("url") or "",
            "pending_update_count": webhook.get("pending_update_count"),
        }

    def ensure_polling_mode(self) -> None:
        self._api("deleteWebhook", http_timeout=20.0, drop_pending_updates=False)

    def start(self) -> None:
        if self.running:
            return
        if not self.bot_token:
            raise ValueError(
                "Telegram bot token missing. Set bot_token in ~/.kittysploit/telegram.toml "
                "or KITTYSPLOIT_TELEGRAM_BOT_TOKEN."
            )
        if not self.allowed_chat_ids:
            raise ValueError(
                "No allowed_chat_ids configured. Add your Telegram chat ID to "
                "~/.kittysploit/telegram.toml or KITTYSPLOIT_TELEGRAM_ALLOWED_CHAT_IDS."
            )

        self._stop_event.clear()
        self.last_error = None
        info = self.probe()
        self.bot_username = info.get("username")
        if info.get("webhook_url"):
            self.ensure_polling_mode()
        self._thread = threading.Thread(
            target=self._poll_loop,
            name="kittysploit-telegram",
            daemon=True,
        )
        self._thread.start()
        self.running = True
        self.started_at = time.time()
        logger.info("Telegram bot polling started (role=%s)", self._remote.role_label())

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=float(self.poll_timeout) + 5.0)
        self._thread = None
        logger.info("Telegram bot stopped")

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                data = self._api(
                    "getUpdates",
                    http_timeout=float(self.poll_timeout) + 15.0,
                    offset=self._offset,
                    timeout=self.poll_timeout,
                    allowed_updates=["message", "callback_query"],
                )
                for update in data.get("result") or []:
                    self._offset = max(self._offset, int(update.get("update_id", 0)) + 1)
                    if update.get("callback_query"):
                        self._handle_callback(update["callback_query"])
                    elif update.get("message"):
                        self._handle_message(update["message"])
            except RuntimeError as exc:
                self.last_error = str(exc)
                logger.warning("Telegram poll error: %s", exc)
                if self._stop_event.wait(3.0):
                    break
            except Exception as exc:
                self.last_error = str(exc)
                logger.exception("Telegram poll unexpected error")
                if self._stop_event.wait(3.0):
                    break

    def _authorized(self, chat_id: int) -> bool:
        return chat_id in self.allowed_chat_ids

    def _handle_callback(self, query: Dict[str, Any]) -> None:
        message = query.get("message") or {}
        chat = message.get("chat") or {}
        try:
            chat_id = int(chat.get("id"))
        except (TypeError, ValueError):
            return
        if not self._authorized(chat_id):
            return
        data = str(query.get("data") or "")
        cb_id = str(query.get("id") or "")
        text, markup = self._process_callback_data(data, chat_id)
        self.answer_callback(cb_id)
        if text:
            self.send_message(chat_id, text, reply_markup=markup)

    def _refresh_session_cache(self, chat_id: int) -> List[Dict[str, Any]]:
        rows = fetch_session_rows(self.framework)
        self._session_rows[chat_id] = rows
        return rows

    def _sessions_view(self, chat_id: int, page: int = 0) -> tuple[str, Dict[str, Any]]:
        rows = self._refresh_session_cache(chat_id)
        self._session_pages[chat_id] = page
        text = format_sessions_text(rows, page=page)
        return text, sessions_list_keyboard(rows, page=page)

    def _enter_focus(self, chat_id: int, row: Dict[str, Any], index: int) -> str:
        if not self.operator:
            return (
                "Operator role required for shell chat.\n"
                "Restart: telegram start --role operator"
            )
        sid = str(row.get("id") or "")
        kind = str(row.get("kind") or "standard")
        label = f"{sid[:8]}.. ({kind})"
        self._focus[chat_id] = {
            "session_id": sid,
            "index": index,
            "kind": kind,
            "label": label,
        }
        self._pending_exec.pop(chat_id, None)
        return (
            f"Shell chat active on {label}\n"
            "Every message you send now runs on that session.\n"
            "Use the quick buttons below or type commands directly.\n"
            "Console escape: prefix with .. (e.g. ..search apache)\n"
            "Exit: tap Unfocus, send /unfocus, or open Menu."
        )

    def _exit_focus(self, chat_id: int) -> None:
        self._focus.pop(chat_id, None)

    def _focus_banner(self, chat_id: int) -> str:
        state = self._focus.get(chat_id)
        if not state:
            return ""
        return f"[shell {state.get('label', '?')}] "

    def _handle_reply_label(self, chat_id: int, text: str) -> bool:
        """Handle persistent reply-keyboard taps. Return True if handled."""
        if text == BTN_MENU:
            self._exit_focus(chat_id)
            self.send_message(
                chat_id,
                "Main menu:",
                reply_markup=self._remote.inline_keyboard(),
            )
            self.send_message(chat_id, "Navigation:", reply_markup=main_reply_keyboard())
            return True
        if text == BTN_SESSIONS:
            body, markup = self._sessions_view(chat_id, 0)
            self.send_message(chat_id, body, reply_markup=markup)
            return True
        if text == BTN_STATUS:
            self.send_message(chat_id, self._remote.format_status())
            return True
        if text == BTN_SERVICES:
            self.send_message(
                chat_id,
                self._remote.format_services(),
                reply_markup=self._remote.services_keyboard(),
            )
            return True
        if text == BTN_UNFOCUS:
            if chat_id in self._focus:
                label = self._focus[chat_id].get("label", "session")
                self._exit_focus(chat_id)
                self.send_message(
                    chat_id,
                    f"Left shell chat ({label}).",
                    reply_markup=main_reply_keyboard(),
                )
            else:
                self.send_message(chat_id, "No active shell chat.", reply_markup=main_reply_keyboard())
            return True
        return False

    def _session_row(self, chat_id: int, index: int) -> Optional[Dict[str, Any]]:
        rows = self._session_rows.get(chat_id)
        if rows is None:
            rows = self._refresh_session_cache(chat_id)
        if index < 0 or index >= len(rows):
            return None
        return rows[index]

    def _handle_session_callback(
        self, chat_id: int, data: str
    ) -> tuple[Optional[str], Optional[Dict[str, Any]]]:
        parsed = parse_session_callback(data)
        if not parsed:
            return None, None
        kind, payload = parsed

        if kind == "list":
            page = self._session_pages.get(chat_id, 0)
            return self._sessions_view(chat_id, page)

        if kind == "page":
            return self._sessions_view(chat_id, int(payload))

        if kind == "pick":
            index = int(payload)
            row = self._session_row(chat_id, index)
            if not row:
                return "Session no longer available. Refreshing list.", self._sessions_view(chat_id, 0)[1]
            return session_menu_title(row), session_menu_keyboard(index, row, operator=self.operator)

        if kind == "menu_action":
            index, action, extra = payload
            row = self._session_row(chat_id, index)
            if not row:
                return "Session not found.", self._sessions_view(chat_id, 0)[1]
            sid = str(row.get("id") or "")

            if action == "dt":
                return self._remote.format_session_detail(sid), session_menu_keyboard(
                    index, row, operator=self.operator
                )
            if action == "rf":
                self._refresh_session_cache(chat_id)
                row = self._session_row(chat_id, index) or row
                return session_menu_title(row), session_menu_keyboard(index, row, operator=self.operator)
            if action in ("ex", "fc", "focus"):
                msg = self._enter_focus(chat_id, row, index)
                kind = str(row.get("kind") or "standard")
                if "Operator role" in msg:
                    return msg, session_menu_keyboard(index, row, operator=False)
                return (
                    msg,
                    focus_reply_keyboard(kind=kind),
                )
            if action == "preset" and extra is not None:
                cmd = preset_command(row, int(extra))
                if not cmd:
                    return "Unknown preset.", session_menu_keyboard(index, row, operator=self.operator)
                body = self._remote.session_exec(sid, cmd)
                return body, session_menu_keyboard(index, row, operator=self.operator)
            if action == "kl":
                body = self._remote.session_kill(sid)
                self._refresh_session_cache(chat_id)
                return body, self._sessions_view(chat_id, 0)[1]

        return None, None

    def _process_callback_data(
        self, data: str, chat_id: int
    ) -> tuple[Optional[str], Optional[Dict[str, Any]]]:
        if data.startswith(("sl:", "sm:")):
            return self._handle_session_callback(chat_id, data)

        console, _tier, static = resolve_callback(data, operator=self.operator)
        if static:
            if static.startswith("__act__:"):
                action = static.split(":", 2)[2]
                if action == "sessions":
                    return self._sessions_view(chat_id, 0)
                return self._dispatch_action(action), None
            if static == "__menu__:services":
                return self._remote.format_services(), self._remote.services_keyboard()
            if static == "__menu__:main":
                return "Main menu:", self._remote.inline_keyboard()
            if static == "__menu__:overview":
                return self._remote.format_services(), self._remote.services_keyboard()
            if static == "__hint__:search":
                return "Send: /search <terms> or type a search line (e.g. search type:exploit cve:2024)", None
            if static.startswith("__panel__:"):
                code = static.split(":", 2)[2]
                svc = SERVICE_DEFS.get(code)
                title = svc.title if svc else code
                kb = self._remote.service_panel_keyboard(code)
                return f"{title} panel — pick an action:", kb
            return static, None
        if console:
            _ok, body = self._remote.run_console(console)
            kb = self._remote.service_panel_keyboard(data.split(":", 1)[0]) if ":" in data else None
            return body, kb
        return None, None

    def _dispatch_action(self, action: str) -> str:
        if action == "status":
            return self._remote.format_status()
        if action == "sessions":
            return self._remote.format_sessions()
        if action == "jobs":
            return self._remote.format_jobs()
        if action == "help":
            return self._remote.help_text()
        return "Unknown action."

    def _handle_message(self, message: Dict[str, Any]) -> None:
        chat = message.get("chat") or {}
        try:
            chat_id = int(chat.get("id"))
        except (TypeError, ValueError):
            return

        text = str(message.get("text") or "").strip()
        if not text:
            return

        self.messages_handled += 1

        if not self._authorized(chat_id):
            if chat_id not in self._notified_unknown:
                self._notified_unknown.add(chat_id)
            self.send_message(
                chat_id,
                "Unauthorized for this KittySploit instance.\n"
                f"Your chat_id is {chat_id}.\n"
                "Add it to ~/.kittysploit/telegram.toml allowed_chat_ids, "
                "then `telegram stop` and `telegram start`.",
            )
            return

        if self._handle_reply_label(chat_id, text):
            return

        if text.startswith("/"):
            self._handle_bot_command(chat_id, text)
            return

        focus = self._focus.get(chat_id)
        if focus:
            if text.startswith(".."):
                line = normalize_console_line(text[2:].strip())
                _ok, body = self._remote.run_console(line)
                self.send_message(chat_id, f"{self._focus_banner(chat_id)}{body}")
                return
            sid = str(focus.get("session_id") or "")
            body = self._remote.session_exec(sid, text)
            self.send_message(
                chat_id,
                f"{self._focus_banner(chat_id)}{body}",
                reply_markup=focus_reply_keyboard(kind=str(focus.get("kind") or "standard")),
            )
            return

        pending = self._pending_exec.get(chat_id)
        if pending:
            if text.lower() in ("cancel", "abort"):
                self._pending_exec.pop(chat_id, None)
                self.send_message(chat_id, "Exec cancelled.")
                return
            sid = str(pending.get("session_id") or "")
            self._pending_exec.pop(chat_id, None)
            self.send_message(chat_id, self._remote.session_exec(sid, text))
            return

        line = normalize_console_line(text)
        _ok, body = self._remote.run_console(line)
        self.send_message(chat_id, body, reply_markup=main_reply_keyboard())

    def _handle_bot_command(self, chat_id: int, text: str) -> None:
        lower = self._command_name(text)
        parts = text.split(maxsplit=1)
        arg = parts[1].strip() if len(parts) > 1 else ""

        if lower in ("/start", "/help"):
            self.send_message(
                chat_id,
                self._remote.help_text(),
                reply_markup=self._remote.inline_keyboard(),
            )
            self.send_message(chat_id, "Quick navigation:", reply_markup=main_reply_keyboard())
            return
        if lower in ("/unfocus", "/shell"):
            if chat_id in self._focus:
                label = self._focus[chat_id].get("label", "")
                self._exit_focus(chat_id)
                self.send_message(
                    chat_id,
                    f"Shell chat ended ({label}).",
                    reply_markup=main_reply_keyboard(),
                )
            else:
                self.send_message(
                    chat_id,
                    "No shell chat. Use /sessions → Open shell chat.",
                    reply_markup=main_reply_keyboard(),
                )
            return
        if lower == "/focus":
            if arg.isdigit():
                row = self._session_row(chat_id, int(arg))
                if not row:
                    self.send_message(chat_id, "Invalid session index.")
                    return
                msg = self._enter_focus(chat_id, row, int(arg))
                self.send_message(
                    chat_id,
                    msg,
                    reply_markup=focus_reply_keyboard(kind=str(row.get("kind") or "standard")),
                )
                return
            text_body, markup = self._sessions_view(chat_id, 0)
            text_body += "\n\nPick a session, then Open shell chat."
            self.send_message(chat_id, text_body, reply_markup=markup)
            return
        if lower == "/menu":
            self.send_message(chat_id, "Menu:", reply_markup=self._remote.inline_keyboard())
            return
        if lower == "/services":
            self.send_message(
                chat_id,
                self._remote.format_services(),
                reply_markup=self._remote.services_keyboard(),
            )
            return
        if lower == "/listen":
            if not arg or not arg.isdigit():
                self.send_message(
                    chat_id,
                    "Usage: /listen <port>\nOr open /services → Listen :4444",
                    reply_markup=self._remote.services_keyboard(),
                )
                return
            _ok, body = self._remote.run_console(f"listen -p {arg}")
            self.send_message(chat_id, body)
            return
        if lower == "/status":
            self.send_message(chat_id, self._remote.format_status())
            return
        if lower == "/sessions":
            text_body, markup = self._sessions_view(chat_id, 0)
            self.send_message(chat_id, text_body, reply_markup=markup)
            return
        if lower == "/cancel":
            self._pending_exec.pop(chat_id, None)
            self._exit_focus(chat_id)
            self.send_message(chat_id, "Cancelled.", reply_markup=main_reply_keyboard())
            return
        if lower == "/jobs":
            self.send_message(chat_id, self._remote.format_jobs())
            return
        if lower == "/ping":
            self.send_message(chat_id, f"pong ({self._remote.role_label()})")
            return
        if lower == "/role":
            self.send_message(
                chat_id,
                f"Current role: {self._remote.role_label()}\n"
                "Viewer: status, /services panels, search, show, use, set.\n"
                "Operator: start/stop services, run, listen, /exec.\n"
                "Restart: telegram start --role operator",
            )
            return
        if lower == "/search":
            if not arg:
                self.send_message(chat_id, "Usage: /search wordpress type:exploit")
                return
            _ok, body = self._remote.run_console(f"search {arg}")
            self.send_message(chat_id, body)
            return
        if lower == "/session":
            if not arg:
                self.send_message(chat_id, "Usage: /session <session-uuid>")
                return
            self.send_message(chat_id, self._remote.format_session_detail(arg))
            return
        if lower == "/exec":
            if not arg:
                self.send_message(chat_id, "Usage: /exec <session_id> <command>")
                return
            exec_parts = arg.split(maxsplit=1)
            if len(exec_parts) < 2:
                self.send_message(chat_id, "Usage: /exec <session_id> <command>")
                return
            self.send_message(chat_id, self._remote.session_exec(exec_parts[0], exec_parts[1]))
            return
        if lower == "/kill":
            if not arg:
                self.send_message(chat_id, "Usage: /kill <session_id>")
                return
            self.send_message(chat_id, self._remote.session_kill(arg))
            return
        if lower == "/cmd" or lower.startswith("/cmd@"):
            if not arg:
                self.send_message(chat_id, "Usage: /cmd search cve:2024 type:exploit")
                return
            _ok, body = self._remote.run_console(normalize_console_line(arg))
            self.send_message(chat_id, body)
            return

        self.send_message(chat_id, "Unknown command. Try /menu or /help.")

    def help_text(self) -> str:
        return self._remote.help_text()


def start_telegram_service(
    framework,
    *,
    bot_token: str = "",
    allowed_chat_ids: Optional[List[int]] = None,
    dangerous_consent: bool = False,
    operator: Optional[bool] = None,
    poll_timeout: int = 50,
) -> TelegramBotService:
    service = TelegramBotService(
        framework,
        bot_token=bot_token,
        allowed_chat_ids=allowed_chat_ids,
        dangerous_consent=dangerous_consent,
        operator=operator,
        poll_timeout=poll_timeout,
    )
    service.start()
    return service