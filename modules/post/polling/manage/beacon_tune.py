#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Update per-session HTTP polling beacon profile overrides."""

from typing import Any, Dict, Optional

from kittysploit import *
from lib.c2.beacon_profile import BeaconProfile


KEY_MAP = {
    "sleep": "poll_interval",
    "poll_interval": "poll_interval",
    "jitter": "jitter_percent",
    "jitter_percent": "jitter_percent",
    "kill_date": "kill_date",
    "working_hours": "working_hours",
    "timezone": "timezone",
    "sleep_outside_hours": "sleep_outside_hours",
    "user_agent": "user_agent",
}


class Module(Post):
    __info__ = {
        "name": "Polling Beacon Tune",
        "description": (
            "Set poll_interval, jitter, kill_date, working_hours, etc. on a "
            "reverse HTTP polling session (same as `beacon set`)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.POLLING,
        "tags": ["polling", "beacon", "manage", "post"],
        "agent": {"risk": "active", "approval_required": True, "effects": ["c2_config"]},
    }

    key = OptString("poll_interval", "Profile field (sleep, jitter, kill_date, …)", True)
    value = OptString("30", "New value (empty clears optional fields)", False)
    show_only = OptBool(False, "Only show effective profile, do not set", False)

    def _sid(self) -> str:
        sid = getattr(self, "session_id", "")
        return str(sid.value if hasattr(sid, "value") else sid or "").strip()

    def _session(self):
        sid = self._sid()
        if not sid or not self.framework:
            return None
        return self.framework.session_manager.get_session(sid)

    def _listener_for(self, sess) -> Optional[Any]:
        data = sess.data or {}
        lid = data.get("listener_id")
        if lid:
            return getattr(self.framework, "active_listeners", {}).get(lid)
        for listener in getattr(self.framework, "active_listeners", {}).values():
            if hasattr(listener, "set_session_profile"):
                sid = self._sid()
                if sid in getattr(listener, "_session_to_client_id", {}):
                    return listener
                if sid in getattr(listener, "_pending_commands", {}):
                    return listener
        return None

    def _show_profile(self, overrides: Dict[str, Any]) -> None:
        try:
            profile = BeaconProfile(**{k: v for k, v in overrides.items() if v is not None})
        except Exception:
            profile = BeaconProfile()
            profile = profile.with_overrides(**overrides) if overrides else profile
        print_info(f"  poll_interval        = {profile.poll_interval}")
        print_info(f"  jitter_percent       = {profile.jitter_percent}")
        print_info(f"  kill_date            = {profile.kill_date or '(none)'}")
        print_info(f"  working_hours        = {profile.working_hours or '(always)'}")
        print_info(f"  timezone             = {profile.timezone}")
        print_info(f"  sleep_outside_hours  = {profile.sleep_outside_hours}")
        print_info(f"  user_agent           = {profile.user_agent}")

    def run(self):
        sess = self._session()
        if not sess:
            print_error("Polling session not found")
            return False
        sid = self._sid()
        data = dict(sess.data or {})
        overrides = dict(data.get("beacon_overrides") or {})

        if self.show_only:
            print_info("=" * 80)
            print_status(f"Beacon profile session {sid}")
            self._show_profile(overrides)
            return True

        raw_key = str(self.key or "").strip().lower()
        field = KEY_MAP.get(raw_key)
        if not field:
            print_error(f"Unknown key: {raw_key}")
            print_info(f"Valid: {', '.join(sorted(set(KEY_MAP.keys())))}")
            return False

        value = str(self.value if hasattr(self.value, "value") else self.value or "").strip()
        if value in ('""', "''"):
            value = ""

        if field in ("poll_interval", "jitter_percent", "sleep_outside_hours"):
            if not value:
                print_error("Numeric fields require an explicit value")
                return False
            try:
                coerced: Any = float(value) if "." in value else int(value)
            except ValueError:
                print_error(f"Invalid number: {value}")
                return False
        else:
            coerced = value or None

        if coerced is None:
            overrides.pop(field, None)
        else:
            overrides[field] = coerced

        self.framework.session_manager.update_session_data(sid, {"beacon_overrides": overrides})

        listener = self._listener_for(sess)
        if listener and hasattr(listener, "set_session_profile"):
            listener.set_session_profile(sid, **{field: coerced})

        print_success(f"beacon {sid}: {field}={coerced!r}")
        print_info("Effective profile:")
        self._show_profile(overrides)
        return True