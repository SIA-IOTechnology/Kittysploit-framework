# -*- coding: utf-8 -*-
"""Oracle protocol helpers (TNS, XDB HTTP, ELF profiles, Oracle24Shell)."""

from lib.protocols.oracle.oracle24shell import (
    BUILTIN_PROFILES,
    Oracle24shell,
    exploit_19c_local,
    exploit_once,
)
from lib.protocols.oracle.xdb_binary import (
    OracleXdbBinary,
    derive_oracle_xdb_profile,
    load_oracle_xdb_profile,
)
from lib.protocols.oracle.xdb_tns import (
    OracleXdbConnection,
    OracleXdbTns,
    fingerprint_na_version,
    probe_xdb_auth_signature,
)

__all__ = [
    "BUILTIN_PROFILES",
    "Oracle24shell",
    "OracleXdbBinary",
    "OracleXdbConnection",
    "OracleXdbTns",
    "derive_oracle_xdb_profile",
    "exploit_19c_local",
    "exploit_once",
    "fingerprint_na_version",
    "load_oracle_xdb_profile",
    "probe_xdb_auth_signature",
]