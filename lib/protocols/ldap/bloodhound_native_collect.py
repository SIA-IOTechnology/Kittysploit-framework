#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KittySploit native LDAP collector (BloodHound CE JSON, DCOnly — no bloodhound-python)."""

from __future__ import annotations

import json
import os
import shutil
import struct
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Sequence, Tuple

try:
    from ldap3 import ALL, BASE, NTLM, SUBTREE, Connection, Server
    from ldap3.core.exceptions import LDAPException

    LDAP3_AVAILABLE = True
except ImportError:
    LDAP3_AVAILABLE = False

_UAC_ACCOUNTDISABLE = 0x0002
_UAC_PASSWD_NOTREQD = 0x0020
_UAC_DONT_EXPIRE_PASSWORD = 0x10000
_UAC_TRUSTED_FOR_DELEGATION = 0x80000
_UAC_NOT_DELEGATED = 0x100000
_UAC_DONT_REQUIRE_PREAUTH = 0x400000
_UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
_BLANK_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
_LDAP_PAGE_SIZE = 1000


def native_bloodhound_available() -> bool:
    return bool(LDAP3_AVAILABLE)


def object_sid_to_str(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("S-"):
            return s
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
        if len(data) < 8:
            return ""
        revision = data[0]
        subauth_count = data[1]
        if len(data) < 8 + (subauth_count * 4):
            return ""
        authority = int.from_bytes(data[2:8], "big")
        parts: List[str] = [f"S-{revision}-{authority}"]
        offset = 8
        for _ in range(subauth_count):
            if offset + 4 > len(data):
                break
            subauth = struct.unpack("<I", data[offset : offset + 4])[0]
            parts.append(str(subauth))
            offset += 4
        return "-".join(parts)
    return str(raw).strip()


def object_guid_to_str(raw: Any) -> str:
    """Return the canonical AD GUID (AD stores the first fields little-endian)."""
    if raw is None:
        return ""
    if isinstance(raw, uuid.UUID):
        return str(raw).upper()
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
        if len(data) != 16:
            return ""
        try:
            return str(uuid.UUID(bytes_le=data)).upper()
        except ValueError:
            return ""
    value = str(raw).strip().strip("{}")
    try:
        return str(uuid.UUID(value)).upper()
    except (ValueError, AttributeError):
        return value.upper() if value else ""


def _attr_str(entry: Any, name: str) -> str:
    if isinstance(entry, Mapping):
        attrs = entry.get("attributes") if isinstance(entry.get("attributes"), Mapping) else entry
        val = attrs.get(name) if isinstance(attrs, Mapping) else None
        if isinstance(val, (list, tuple)):
            val = val[0] if val else None
        return "" if val is None else str(val)
    v = getattr(entry, name, None)
    if v is None:
        return ""
    if hasattr(v, "value"):
        val = v.value
        return "" if val is None else str(val)
    if hasattr(v, "values") and v.values:
        return str(v.values[0])
    return str(v) if v is not None else ""


def _attr_list(entry: Any, name: str) -> List[str]:
    if isinstance(entry, Mapping):
        attrs = entry.get("attributes") if isinstance(entry.get("attributes"), Mapping) else entry
        val = attrs.get(name) if isinstance(attrs, Mapping) else None
        if val is None:
            return []
        if isinstance(val, (list, tuple, set)):
            return [str(x) for x in val]
        return [str(val)]
    v = getattr(entry, name, None)
    if v is None:
        return []
    if hasattr(v, "values"):
        return [str(x) for x in (v.values or [])]
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return [str(v)]


def _entry_sid(entry: Any) -> str:
    if isinstance(entry, Mapping):
        raw_attrs = entry.get("raw_attributes") or {}
        raw_values = raw_attrs.get("objectSid") if isinstance(raw_attrs, Mapping) else None
        if raw_values:
            return object_sid_to_str(raw_values[0])
    attr = getattr(entry, "objectSid", None)
    if attr is not None and hasattr(attr, "raw_values") and attr.raw_values:
        return object_sid_to_str(attr.raw_values[0])
    return object_sid_to_str(_attr_str(entry, "objectSid"))


def _attr_sid(entry: Any, name: str) -> str:
    if isinstance(entry, Mapping):
        raw_attrs = entry.get("raw_attributes") or {}
        raw_values = raw_attrs.get(name) if isinstance(raw_attrs, Mapping) else None
        if raw_values:
            return object_sid_to_str(raw_values[0])
    attr = getattr(entry, name, None)
    if attr is not None and hasattr(attr, "raw_values") and attr.raw_values:
        return object_sid_to_str(attr.raw_values[0])
    return object_sid_to_str(_attr_str(entry, name))


def _attr_sids(entry: Any, name: str) -> List[str]:
    raw_values: Sequence[Any] = []
    if isinstance(entry, Mapping):
        raw_attrs = entry.get("raw_attributes") or {}
        if isinstance(raw_attrs, Mapping):
            raw_values = raw_attrs.get(name) or []
    else:
        attr = getattr(entry, name, None)
        if attr is not None and hasattr(attr, "raw_values"):
            raw_values = attr.raw_values or []
    values = [object_sid_to_str(value) for value in raw_values]
    if not values:
        values = [object_sid_to_str(value) for value in _attr_list(entry, name)]
    return [value for value in values if value]


def _entry_guid(entry: Any) -> str:
    if isinstance(entry, Mapping):
        raw_attrs = entry.get("raw_attributes") or {}
        raw_values = raw_attrs.get("objectGUID") if isinstance(raw_attrs, Mapping) else None
        if raw_values:
            return object_guid_to_str(raw_values[0])
    attr = getattr(entry, "objectGUID", None)
    if attr is not None and hasattr(attr, "raw_values") and attr.raw_values:
        return object_guid_to_str(attr.raw_values[0])
    return object_guid_to_str(_attr_str(entry, "objectGUID"))


def _entry_identifier(entry: Any) -> str:
    return _entry_sid(entry) or _entry_guid(entry)


def _attr_int(entry: Any, name: str, default: int = 0) -> int:
    try:
        return int(_attr_str(entry, name) or default)
    except (TypeError, ValueError):
        return default


def _ad_filetime_to_unix(value: Any) -> int:
    """Convert an AD FILETIME to Unix seconds; preserve already-small epochs."""
    try:
        raw = int(value or 0)
    except (TypeError, ValueError):
        return 0
    if raw <= 0:
        return 0
    if raw < 10_000_000_000:
        return raw
    return max(0, int(raw / 10_000_000 - 11_644_473_600))


def _entry_dn(entry: Any) -> str:
    if isinstance(entry, Mapping):
        return str(entry.get("dn") or _attr_str(entry, "distinguishedName") or "")
    return str(getattr(entry, "entry_dn", None) or _attr_str(entry, "distinguishedName") or "")


def _parent_dn(dn: str) -> str:
    escaped = False
    for index, char in enumerate(str(dn or "")):
        if char == "\\" and not escaped:
            escaped = True
            continue
        if char == "," and not escaped:
            return dn[index + 1 :].strip()
        escaped = False
    return ""


def _fqdn_from_base_dn(base_dn: str) -> str:
    parts: List[str] = []
    for piece in (base_dn or "").split(","):
        piece = piece.strip()
        if piece.upper().startswith("DC="):
            parts.append(piece[3:])
    return ".".join(parts).upper()


def _bind_user(domain: str, username: str) -> str:
    user = str(username or "").strip()
    if not user:
        return ""
    if "\\" in user or "@" in user:
        return user
    dom = str(domain or "").strip()
    if dom:
        return f"{user}@{dom.lower()}"
    return user


def _primary_group_sid(domain_sid: str, primary_group_id: int) -> str:
    if not domain_sid or primary_group_id <= 0:
        return ""
    return f"{domain_sid}-{primary_group_id}"


def _enabled_from_uac(uac: int) -> bool:
    return not bool(int(uac or 0) & _UAC_ACCOUNTDISABLE)


def _object_type(type_name: str) -> str:
    mapping = {
        "user": "User",
        "group": "Group",
        "computer": "Computer",
        "domain": "Domain",
        "ou": "OU",
        "container": "Container",
        "gpo": "GPO",
    }
    return mapping.get(str(type_name or "").lower(), "Base")


def _principal_ref(identifier: str, type_name: str = "") -> Dict[str, str]:
    ref = {"ObjectIdentifier": identifier}
    if type_name:
        ref["ObjectType"] = _object_type(type_name)
    return ref


def _member_of_sids(
    dn_list: Sequence[str],
    dn_to_object: Mapping[str, Tuple[str, str]],
) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for dn in dn_list or []:
        resolved = dn_to_object.get(str(dn).lower())
        if resolved and resolved[0]:
            out.append(_principal_ref(resolved[0], resolved[1]))
    return out


def _ce_wrap(type_name: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "meta": {
            "type": type_name,
            "count": len(rows),
            "version": 6,
            "collector": "kittysploit-native-ldap",
        },
        "data": rows,
    }


def _write_ce_json(workdir: Path, filename: str, payload: Dict[str, Any]) -> Path:
    path = workdir / filename
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _zip_json_outputs(
    workdir: Path,
    zip_path: Path,
    json_paths: Optional[Sequence[Path]] = None,
) -> Optional[Path]:
    jsons = sorted(json_paths or workdir.glob("*.json"))
    if not jsons:
        return None
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for jf in jsons:
            zf.write(jf, arcname=jf.name)
    return zip_path if zip_path.is_file() else None


def _ldap_search(
    conn: Connection,
    base: str,
    filt: str,
    attributes: List[str],
    *,
    size_limit: int = 0,
) -> List[Any]:
    rows: List[Any] = []
    seen_dns = set()
    cookie: Any = None
    while True:
        ok = conn.search(
            search_base=base,
            search_filter=filt,
            search_scope=SUBTREE,
            attributes=attributes,
            size_limit=size_limit or 0,
            paged_size=_LDAP_PAGE_SIZE,
            paged_cookie=cookie,
        )
        result = conn.result if isinstance(getattr(conn, "result", None), dict) else {}
        if not ok and int(result.get("result") or 0) not in (0, 4):
            raise RuntimeError(result.get("message") or result.get("description") or "LDAP search failed")
        for entry in list(conn.entries):
            dn = _entry_dn(entry).lower()
            if dn and dn in seen_dns:
                continue
            if dn:
                seen_dns.add(dn)
            rows.append(entry)
            if size_limit and len(rows) >= size_limit:
                return rows[:size_limit]
        controls = result.get("controls") or {}
        page = controls.get("1.2.840.113556.1.4.319") or {}
        value = page.get("value") if isinstance(page, Mapping) else {}
        cookie = value.get("cookie") if isinstance(value, Mapping) else None
        if not cookie:
            break
    return rows


class _NativeLdap:
    def __init__(
        self,
        *,
        host: str,
        domain: str,
        username: str,
        password: str,
        hashes: str = "",
        use_ldaps: bool = False,
    ):
        self.host = host
        self.domain = domain
        self.username = username
        self.password = password
        self.hashes = hashes
        self.use_ldaps = use_ldaps
        self.conn: Optional[Connection] = None
        self.base_dn = ""
        self.domain_sid = ""

    def connect(self) -> None:
        if not LDAP3_AVAILABLE:
            raise RuntimeError("ldap3 is not installed")
        port = 636 if self.use_ldaps else 389
        server = Server(self.host, port=port, use_ssl=self.use_ldaps, get_info=ALL, connect_timeout=20)
        bind_user = _bind_user(self.domain, self.username)
        bind_password = self.password
        authentication = None
        if self.hashes:
            bind_user = self.username
            if "@" in bind_user and "\\" not in bind_user:
                user_part, upn_domain = bind_user.split("@", 1)
                short_domain = (upn_domain or self.domain).split(".", 1)[0].upper()
                bind_user = f"{short_domain}\\{user_part}"
            elif "\\" not in bind_user:
                short_domain = self.domain.split(".", 1)[0].upper()
                bind_user = f"{short_domain}\\{bind_user}"
            bind_password = self.hashes
            if ":" not in bind_password:
                bind_password = f"{_BLANK_LM_HASH}:{bind_password}"
            elif bind_password.startswith(":"):
                bind_password = f"{_BLANK_LM_HASH}{bind_password}"
            authentication = NTLM
        connection_kwargs: Dict[str, Any] = {
            "user": bind_user,
            "password": bind_password,
            "auto_bind": True,
            "auto_range": True,
            "receive_timeout": 60,
        }
        if authentication is not None:
            connection_kwargs["authentication"] = authentication
        self.conn = Connection(server, **connection_kwargs)
        if not self.conn.bound:
            raise RuntimeError("LDAP bind failed")
        self.conn.search("", "(objectClass=*)", BASE, attributes=["defaultNamingContext"])
        if self.conn.entries:
            self.base_dn = _attr_str(self.conn.entries[0], "defaultNamingContext")
        if not self.base_dn and server.info:
            raw = server.info.raw.get("defaultNamingContext") or [b""]
            val = raw[0]
            self.base_dn = val.decode("utf-8", errors="replace") if isinstance(val, bytes) else str(val)
        if not self.base_dn:
            raise RuntimeError("Could not resolve domain naming context")
        self.conn.search(self.base_dn, "(objectClass=domain)", BASE, attributes=["objectSid"])
        if self.conn.entries:
            dsid = _entry_sid(self.conn.entries[0])
            self.domain_sid = dsid
            parts = dsid.split("-")
            if len(parts) >= 8:
                self.domain_sid = "-".join(parts[:7])

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.unbind()
            except Exception:
                pass
            self.conn = None

    def search_all(self, filt: str, attributes: List[str]) -> List[Any]:
        if not self.conn or not self.base_dn:
            return []
        try:
            return _ldap_search(self.conn, self.base_dn, filt, attributes)
        except LDAPException as exc:
            raise RuntimeError(f"LDAP search failed: {exc}") from exc


def _build_dn_object_map(
    typed_entries: Iterable[Tuple[str, Iterable[Any]]],
) -> Dict[str, Tuple[str, str]]:
    out: Dict[str, Tuple[str, str]] = {}
    for type_name, entries in typed_entries:
        for entry in entries:
            dn = _entry_dn(entry).lower()
            if not dn:
                continue
            identifier = _entry_identifier(entry)
            if identifier:
                out.setdefault(dn, (identifier, type_name))
    return out


def _contained_by(entry: Any, dn_to_object: Mapping[str, Tuple[str, str]]) -> Optional[Dict[str, str]]:
    parent = dn_to_object.get(_parent_dn(_entry_dn(entry)).lower())
    if not parent:
        return None
    return _principal_ref(parent[0], parent[1])


def _collect_dconly(ld: _NativeLdap) -> Dict[str, List[Dict[str, Any]]]:
    fqdn = _fqdn_from_base_dn(ld.base_dn) or ld.domain.upper()
    domain_sid = ld.domain_sid

    user_attrs = [
        "sAMAccountName",
        "distinguishedName",
        "objectSid",
        "memberOf",
        "primaryGroupID",
        "userAccountControl",
        "adminCount",
        "servicePrincipalName",
        "description",
        "pwdLastSet",
        "lastLogon",
        "lastLogonTimestamp",
        "sIDHistory",
        "msDS-AllowedToDelegateTo",
    ]
    group_attrs = [
        "sAMAccountName",
        "distinguishedName",
        "objectSid",
        "member",
        "adminCount",
        "description",
    ]
    computer_attrs = [
        "sAMAccountName",
        "distinguishedName",
        "objectSid",
        "dNSHostName",
        "primaryGroupID",
        "userAccountControl",
        "operatingSystem",
        "operatingSystemVersion",
        "servicePrincipalName",
        "lastLogonTimestamp",
        "pwdLastSet",
        "msDS-AllowedToDelegateTo",
        "ms-Mcs-AdmPwdExpirationTime",
        "memberOf",
        "adminCount",
    ]
    object_attrs = ["distinguishedName", "objectSid", "objectGUID", "name", "objectClass", "description"]
    domain_attrs = [
        "distinguishedName", "objectSid", "objectGUID", "name", "description",
        "ms-DS-MachineAccountQuota", "minPwdLength", "maxPwdAge", "lockoutThreshold",
    ]
    trust_attrs = [
        "distinguishedName", "trustPartner", "securityIdentifier", "trustDirection",
        "trustType", "trustAttributes",
    ]

    domain_entries = ld.search_all("(objectClass=domainDNS)", domain_attrs)
    users = ld.search_all(
        "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))",
        user_attrs,
    )
    groups = ld.search_all("(objectClass=group)", group_attrs)
    computers = ld.search_all("(objectClass=computer)", computer_attrs)
    ous = ld.search_all("(objectClass=organizationalUnit)", object_attrs)
    containers = ld.search_all("(objectClass=container)", object_attrs)
    gpos = ld.search_all("(objectClass=groupPolicyContainer)", object_attrs + ["displayName", "gPCFileSysPath"])
    trusts = ld.search_all("(objectClass=trustedDomain)", trust_attrs)

    dn_to_object = _build_dn_object_map([
        ("domain", domain_entries),
        ("user", users),
        ("group", groups),
        ("computer", computers),
        ("ou", ous),
        ("gpo", gpos),
        ("container", containers),
    ])

    computer_by_host: Dict[str, Tuple[str, str]] = {}
    for entry in computers:
        identifier = _entry_identifier(entry)
        host = _attr_str(entry, "dNSHostName").lower().rstrip(".")
        sam = _attr_str(entry, "sAMAccountName").lower().rstrip("$")
        if identifier:
            if host:
                computer_by_host[host] = (identifier, "computer")
                computer_by_host[host.split(".", 1)[0]] = (identifier, "computer")
            if sam:
                computer_by_host[sam] = (identifier, "computer")

    def delegation_targets(entry: Any) -> List[Dict[str, str]]:
        result: List[Dict[str, str]] = []
        seen = set()
        for spn in _attr_list(entry, "msDS-AllowedToDelegateTo"):
            host = spn.split("/", 1)[-1].split(":", 1)[0].lower().rstrip(".")
            resolved = computer_by_host.get(host) or computer_by_host.get(host.split(".", 1)[0])
            if resolved and resolved[0] not in seen:
                seen.add(resolved[0])
                result.append(_principal_ref(resolved[0], resolved[1]))
        return result

    domain_rows: List[Dict[str, Any]] = []
    if domain_sid:
        domain_entry = domain_entries[0] if domain_entries else None
        trust_rows: List[Dict[str, Any]] = []
        for trust in trusts:
            partner = _attr_str(trust, "trustPartner").upper()
            target_sid = _attr_sid(trust, "securityIdentifier")
            attrs = _attr_int(trust, "trustAttributes", 0)
            if not partner and not target_sid:
                continue
            trust_rows.append({
                "TargetDomainSid": target_sid,
                "TargetDomainName": partner,
                "IsTransitive": not bool(attrs & 0x1),
                "TrustDirection": _attr_int(trust, "trustDirection", 0),
                "TrustType": _attr_int(trust, "trustType", 0),
                "SidFilteringEnabled": bool(attrs & 0x4),
            })
        domain_row: Dict[str, Any] = {
            "ObjectIdentifier": domain_sid,
            "Properties": {
                "name": fqdn,
                "domain": fqdn,
                "domainsid": domain_sid,
                "distinguishedname": ld.base_dn,
                "description": _attr_str(domain_entry, "description") if domain_entry else "",
                "machineaccountquota": _attr_int(domain_entry, "ms-DS-MachineAccountQuota", 0) if domain_entry else 0,
                "minpwdlength": _attr_int(domain_entry, "minPwdLength", 0) if domain_entry else 0,
                "lockoutthreshold": _attr_int(domain_entry, "lockoutThreshold", 0) if domain_entry else 0,
                "highvalue": True,
            },
        }
        if trust_rows:
            domain_row["Trusts"] = trust_rows
        domain_rows.append(domain_row)

    user_rows: List[Dict[str, Any]] = []
    for entry in users:
        sid = _entry_sid(entry)
        if not sid:
            continue
        sam = _attr_str(entry, "sAMAccountName")
        uac = _attr_int(entry, "userAccountControl", 0)
        pgid = _attr_int(entry, "primaryGroupID", 513)
        member_of = _member_of_sids(_attr_list(entry, "memberOf"), dn_to_object)
        allowed_to_delegate = delegation_targets(entry)
        props = {
            "name": f"{sam}@{fqdn}".upper() if sam else sid,
            "samaccountname": sam,
            "distinguishedname": _attr_str(entry, "distinguishedName"),
            "domain": fqdn,
            "domainsid": domain_sid,
            "enabled": _enabled_from_uac(uac),
            "admincount": bool(_attr_int(entry, "adminCount", 0)),
            "serviceprincipalnames": _attr_list(entry, "servicePrincipalName"),
            "hasspn": bool(_attr_list(entry, "servicePrincipalName")),
            "description": _attr_str(entry, "description"),
            "pwdlastset": _ad_filetime_to_unix(_attr_str(entry, "pwdLastSet")),
            "lastlogon": _ad_filetime_to_unix(
                _attr_str(entry, "lastLogonTimestamp") or _attr_str(entry, "lastLogon")
            ),
            "passwordnotreqd": bool(uac & _UAC_PASSWD_NOTREQD),
            "pwdneverexpires": bool(uac & _UAC_DONT_EXPIRE_PASSWORD),
            "dontreqpreauth": bool(uac & _UAC_DONT_REQUIRE_PREAUTH),
            "unconstraineddelegation": bool(uac & _UAC_TRUSTED_FOR_DELEGATION),
            "sensitive": bool(uac & _UAC_NOT_DELEGATED),
            "trustedtoauth": bool(uac & _UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
        }
        row: Dict[str, Any] = {
            "ObjectIdentifier": sid,
            "PrimaryGroupSID": _primary_group_sid(domain_sid, pgid),
            "Properties": props,
        }
        if member_of:
            row["MemberOf"] = member_of
        if allowed_to_delegate:
            row["AllowedToDelegate"] = allowed_to_delegate
        sid_history = _attr_sids(entry, "sIDHistory")
        if sid_history:
            row["HasSIDHistory"] = [_principal_ref(value) for value in sid_history]
        contained = _contained_by(entry, dn_to_object)
        if contained:
            row["ContainedBy"] = contained
        user_rows.append(row)

    group_rows: List[Dict[str, Any]] = []
    for entry in groups:
        sid = _entry_sid(entry)
        if not sid:
            continue
        sam = _attr_str(entry, "sAMAccountName")
        members_dn = _attr_list(entry, "member")
        members: List[Dict[str, str]] = []
        for dn in members_dn:
            resolved = dn_to_object.get(dn.lower())
            if resolved:
                members.append(_principal_ref(resolved[0], resolved[1]))
        row = {
            "ObjectIdentifier": sid,
            "Properties": {
                "name": f"{sam}@{fqdn}".upper() if sam else sid,
                "samaccountname": sam,
                "distinguishedname": _attr_str(entry, "distinguishedName"),
                "domain": fqdn,
                "domainsid": domain_sid,
                "admincount": bool(_attr_int(entry, "adminCount", 0)),
                "description": _attr_str(entry, "description"),
            },
        }
        if members:
            row["Members"] = members
        contained = _contained_by(entry, dn_to_object)
        if contained:
            row["ContainedBy"] = contained
        group_rows.append(row)

    computer_rows: List[Dict[str, Any]] = []
    for entry in computers:
        sid = _entry_sid(entry)
        if not sid:
            continue
        sam = _attr_str(entry, "sAMAccountName").rstrip("$")
        host = _attr_str(entry, "dNSHostName") or f"{sam}.{fqdn}".lower()
        uac = _attr_int(entry, "userAccountControl", 0)
        pgid = _attr_int(entry, "primaryGroupID", 515)
        member_of = _member_of_sids(_attr_list(entry, "memberOf"), dn_to_object)
        allowed_to_delegate = delegation_targets(entry)
        row = {
            "ObjectIdentifier": sid,
            "PrimaryGroupSID": _primary_group_sid(domain_sid, pgid),
            "Properties": {
                "name": host.upper(),
                "samaccountname": _attr_str(entry, "sAMAccountName"),
                "distinguishedname": _attr_str(entry, "distinguishedName"),
                "domain": fqdn,
                "domainsid": domain_sid,
                "enabled": _enabled_from_uac(uac),
                "operatingsystem": _attr_str(entry, "operatingSystem"),
                "operatingsystemversion": _attr_str(entry, "operatingSystemVersion"),
                "admincount": bool(_attr_int(entry, "adminCount", 0)),
                "lastlogon": _ad_filetime_to_unix(_attr_str(entry, "lastLogonTimestamp")),
                "pwdlastset": _ad_filetime_to_unix(_attr_str(entry, "pwdLastSet")),
                "serviceprincipalnames": _attr_list(entry, "servicePrincipalName"),
                "unconstraineddelegation": bool(uac & _UAC_TRUSTED_FOR_DELEGATION),
                "trustedtoauth": bool(uac & _UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
                "haslaps": bool(_attr_str(entry, "ms-Mcs-AdmPwdExpirationTime")),
                "highvalue": pgid == 516,
            },
        }
        if member_of:
            row["MemberOf"] = member_of
        if allowed_to_delegate:
            row["AllowedToDelegate"] = allowed_to_delegate
        contained = _contained_by(entry, dn_to_object)
        if contained:
            row["ContainedBy"] = contained
        computer_rows.append(row)

    def directory_rows(entries: Sequence[Any], type_name: str) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for entry in entries:
            identifier = _entry_identifier(entry)
            if not identifier:
                continue
            name = _attr_str(entry, "displayName") or _attr_str(entry, "name") or identifier
            props = {
                "name": f"{name}@{fqdn}".upper(),
                "distinguishedname": _attr_str(entry, "distinguishedName"),
                "domain": fqdn,
                "domainsid": domain_sid,
                "description": _attr_str(entry, "description"),
            }
            if type_name == "gpo":
                props["gpcpath"] = _attr_str(entry, "gPCFileSysPath")
            row: Dict[str, Any] = {"ObjectIdentifier": identifier, "Properties": props}
            contained = _contained_by(entry, dn_to_object)
            if contained:
                row["ContainedBy"] = contained
            rows.append(row)
        return rows

    ou_rows = directory_rows(ous, "ou")
    container_rows = directory_rows(containers, "container")
    gpo_rows = directory_rows(gpos, "gpo")

    # Remove duplicate containers that are also represented as OUs or GPOs.
    specialized_ids = {
        row["ObjectIdentifier"] for row in [*ou_rows, *gpo_rows] if row.get("ObjectIdentifier")
    }
    container_rows = [
        row for row in container_rows if row.get("ObjectIdentifier") not in specialized_ids
    ]

    return {
        "domains": domain_rows,
        "users": user_rows,
        "groups": group_rows,
        "computers": computer_rows,
        "ous": ou_rows,
        "gpos": gpo_rows,
        "containers": container_rows,
    }


def run_native_dconly_collect(
    *,
    domain: str,
    username: str,
    password: str = "",
    hashes: str = "",
    nameserver: str = "",
    domain_controller: str = "",
    use_ldaps: bool = False,
    zip_output: bool = True,
    output_dir: Optional[str] = None,
    keep_workdir: bool = False,
) -> Dict[str, Any]:
    """Collect AD objects via LDAP (DCOnly) and return a BloodHound-style zip."""
    domain = str(domain or "").strip()
    username = str(username or "").strip()
    if not domain:
        return {"success": False, "error": "domain is required"}
    if not username:
        return {"success": False, "error": "username is required"}
    if not password and not hashes:
        return {"success": False, "error": "password or NT hash is required for native LDAP collect"}
    if not native_bloodhound_available():
        return {"success": False, "error": "ldap3 is not installed", "install_hint": "pip install ldap3"}

    host = (domain_controller or nameserver or domain).strip()
    preview = f"kittysploit-native-ldap -d {domain} -u {username} -ns {host} -c DCOnly"

    if output_dir:
        workdir = Path(output_dir).expanduser().resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        owned_tmpdir = None
    else:
        owned_tmpdir = tempfile.mkdtemp(prefix="ks_bh_native_")
        workdir = Path(owned_tmpdir)

    prefix = f"ks_{int(time.time())}_{uuid.uuid4().hex[:6]}_"
    ld: Optional[_NativeLdap] = None
    try:
        ld = _NativeLdap(
            host=host,
            domain=domain,
            username=username,
            password=password,
            hashes=hashes,
            use_ldaps=bool(use_ldaps),
        )
        ld.connect()
        buckets = _collect_dconly(ld)
    except Exception as exc:
        if not keep_workdir and owned_tmpdir:
            shutil.rmtree(owned_tmpdir, ignore_errors=True)
        return {
            "success": False,
            "error": str(exc),
            "command": preview,
            "cli": "kittysploit-native-ldap",
        }
    finally:
        if ld is not None:
            ld.close()

    json_paths: List[Path] = []
    for label in ("domains", "users", "groups", "computers", "ous", "gpos", "containers"):
        rows = buckets.get(label) or []
        payload = _ce_wrap(label, rows)
        json_paths.append(_write_ce_json(workdir, f"{prefix}{label}.json", payload))

    zip_path = workdir / f"{prefix}BloodHound.zip" if zip_output else None
    final_zip: Optional[Path] = None
    if zip_output and zip_path is not None:
        final_zip = _zip_json_outputs(workdir, zip_path, json_paths)

    final_export: Path = final_zip if final_zip else workdir
    if owned_tmpdir:
        persist_dir = Path(os.path.expanduser("~/.kittysploit/bloodhound_collect"))
        persist_dir.mkdir(parents=True, exist_ok=True)
        if final_zip and final_zip.is_file():
            stored = persist_dir / final_zip.name
            shutil.copy2(final_zip, stored)
            final_zip = stored
            final_export = stored
        elif not zip_output:
            stored_dir = persist_dir / prefix.rstrip("_")
            stored_dir.mkdir(parents=True, exist_ok=True)
            for json_path in json_paths:
                shutil.copy2(json_path, stored_dir / json_path.name)
            final_export = stored_dir

    if not keep_workdir and owned_tmpdir:
        shutil.rmtree(owned_tmpdir, ignore_errors=True)
        owned_tmpdir = None

    stats = {label: len(rows) for label, rows in buckets.items()}
    stats["objects"] = sum(stats.values())

    if zip_output and not final_zip:
        return {
            "success": False,
            "error": "No BloodHound zip produced from native collect",
            "command": preview,
            "stats": stats,
            "cli": "kittysploit-native-ldap",
        }

    export = str(final_export)
    return {
        "success": True,
        "zip_path": export,
        "export_path": export,
        "collection": "DCOnly",
        "domain": domain,
        "cli": "kittysploit-native-ldap",
        "backend": "native",
        "target": host,
        "stdout": f"native DCOnly: {stats}",
        "stderr": "",
        "command": preview,
        "stats": stats,
        "workdir": str(workdir) if workdir.exists() else None,
        "owned_tmpdir": owned_tmpdir if keep_workdir else None,
    }


__all__ = [
    "native_bloodhound_available",
    "object_sid_to_str",
    "object_guid_to_str",
    "run_native_dconly_collect",
]
