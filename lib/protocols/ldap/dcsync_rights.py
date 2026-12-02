#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DCSync replication-rights analysis (class + mixin for LDAP post modules."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional


class DcsyncRightsAnalyzer:
    """Analyze whether an LDAP principal may perform DCSync against the domain NC."""

    guid_get_changes = "1131f6aa"
    guid_get_changes_all = "1131f6ad"
    guid_get_changes_filtered = "1131f6a9"

    @classmethod
    def ldap_escape(cls, value: str) -> str:
        return (
            str(value or "")
            .replace("\\", "\\5c")
            .replace("*", "\\2a")
            .replace("(", "\\28")
            .replace(")", "\\29")
        )

    def resolve_binder_sid(
        self,
        search: Callable[..., List[Any]],
        attr_str: Callable[[Any, str], str],
        username: str,
    ) -> str:
        identity = (username or "").strip()
        sam = identity
        if "\\" in sam:
            sam = sam.split("\\", 1)[1]
        if "@" in sam:
            sam = sam.split("@", 1)[0]
        if not sam:
            return ""
        rows = search(
            f"(&(objectClass=user)(sAMAccountName={self.ldap_escape(sam)}))",
            ["objectSid"],
            size_limit=1,
        )
        if not rows and "@" in identity:
            rows = search(
                f"(&(objectClass=user)(userPrincipalName={self.ldap_escape(identity)}))",
                ["objectSid"],
                size_limit=1,
            )
        if not rows:
            return ""
        return attr_str(rows[0], "objectSid") or ""

    def analyze_domain_acl(
        self,
        domain_entry: Any,
        binder_sid: str,
        attr_str: Callable[[Any, str], str],
    ) -> List[str]:
        reasons: List[str] = []
        if not binder_sid:
            return reasons

        text_parts: List[str] = []
        field = getattr(domain_entry, "nTSecurityDescriptor", None)
        if field is not None and hasattr(field, "raw_values") and field.raw_values:
            for raw in field.raw_values:
                if isinstance(raw, bytes):
                    text_parts.append(raw.decode("latin-1", errors="ignore"))
                else:
                    text_parts.append(str(raw))
        else:
            sd = attr_str(domain_entry, "nTSecurityDescriptor")
            if sd:
                text_parts.append(sd)

        combined = "\n".join(text_parts).lower()
        if binder_sid.lower() not in combined and binder_sid.split("-")[-1] not in combined:
            return reasons

        if self.guid_get_changes in combined or "get-changes" in combined:
            reasons.append("Possible DS-Replication-Get-Changes on domain NC")
        if self.guid_get_changes_all in combined:
            reasons.append("Possible DS-Replication-Get-Changes-All on domain NC")
        if self.guid_get_changes_filtered in combined:
            reasons.append("Possible DS-Replication-Get-Changes-In-Filtered-Set on domain NC")
        return sorted(set(reasons))


class LdapDcsyncMixin(DcsyncRightsAnalyzer):
    """
    Mixin for Post + LdapPostClient modules: uses ``self.search`` / ``self.attr_str``.
    """

    def ldap_bind_username(self) -> str:
        session_id = getattr(self, "session_id", "")
        if hasattr(session_id, "value"):
            session_id = session_id.value
        if not session_id or not getattr(self, "framework", None):
            return ""
        session = self.framework.session_manager.get_session(str(session_id))
        if session and session.data:
            return str(session.data.get("username") or "")
        return ""

    def dcsync_acl_hints(self) -> List[str]:
        user = self.ldap_bind_username()
        if not user:
            return []
        binder_sid = self.resolve_binder_sid(self.search, self.attr_str, user)
        domain_obj = self.get_domain_object()
        if not domain_obj:
            return []
        return self.analyze_domain_acl(domain_obj, binder_sid, self.attr_str)

    def binder_object_sid(self) -> str:
        return self.resolve_binder_sid(self.search, self.attr_str, self.ldap_bind_username())

    def likely_dcsync_capable(self) -> bool:
        return bool(self.dcsync_acl_hints())

    def _module_opt(self, name: str, default: str = "") -> str:
        val = getattr(self, name, default)
        raw = getattr(val, "value", val) if hasattr(val, "value") else val
        return str(raw or default)

    def session_auth_material(self) -> Dict[str, str]:
        """Password, NT hash, or ccache path from LDAP session data + module overrides."""
        session_id = getattr(self, "session_id", "")
        if hasattr(session_id, "value"):
            session_id = session_id.value
        data: Dict[str, str] = {}
        if session_id and getattr(self, "framework", None):
            session = self.framework.session_manager.get_session(str(session_id))
            if session and session.data:
                data = {k: str(v) for k, v in dict(session.data).items() if v is not None}
        user = self._module_opt("auth_user") or data.get("username") or self.ldap_bind_username()
        password = self._module_opt("auth_password") or data.get("password") or ""
        nthash = (self._module_opt("auth_nthash") or data.get("nthash") or "").strip()
        ccache = (self._module_opt("krb5_ccache") or data.get("krb5_ccache") or "").strip()
        domain = str(getattr(self, "domain", "") or self._module_opt("domain") or data.get("domain") or "")
        return {
            "user": user.strip(),
            "password": password,
            "nthash": nthash,
            "ccache": ccache,
            "domain": domain,
        }


_DEFAULT_ANALYZER = DcsyncRightsAnalyzer()


def resolve_binder_sid(search, attr_str, username: str) -> str:
    return _DEFAULT_ANALYZER.resolve_binder_sid(search, attr_str, username)


def analyze_dcsync_acl(
    domain_entry: Any,
    binder_sid: str,
    attr_str: Callable[[Any, str], str],
) -> List[str]:
    return _DEFAULT_ANALYZER.analyze_domain_acl(domain_entry, binder_sid, attr_str)


__all__ = [
    "DcsyncRightsAnalyzer",
    "LdapDcsyncMixin",
    "resolve_binder_sid",
    "analyze_dcsync_acl",
]