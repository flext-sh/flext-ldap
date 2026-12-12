"""Private constants base for flext-ldap.

Owns every LDAP constant value so the public ``constants.py`` facade module
declares no constant directly (ENFORCE-079); the facade re-exports them via
``c.Ldap.*`` through inheritance.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
import ssl
from collections.abc import Mapping, Sequence
from enum import IntEnum, StrEnum, unique
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar

from flext_ldif import FlextLdifConstants
from ldap3.core.exceptions import (
    LDAPException as _Ldap3LDAPException,
    LDAPResponseTimeoutError as _Ldap3ResponseTimeoutError,
)

if TYPE_CHECKING:
    from flext_ldap import t


class FlextLdapConstantsBase:
    """Private constants owner for LDAP defaults, sets, and lookup tables."""

    @unique
    class Status(StrEnum):
        """LDAP operation status values."""

        PENDING = "pending"
        RUNNING = "running"
        COMPLETED = "completed"
        FAILED = "failed"

    @unique
    class OperationName(StrEnum):
        """LDAP operation name constants."""

        CONNECT = "connect"
        SEARCH = "search"
        LDAP3_TO_LDIF_ENTRY = "ldap3_to_ldif_entry"
        LDIF_ENTRY_TO_LDAP3_ATTRIBUTES = "ldif_entry_to_ldap3_attributes"
        BIND = "bind"
        UNBIND = "unbind"
        SYNC = "sync"
        BATCH_UPSERT = "batch_upsert"
        PLAN_UPSERT = "plan_upsert"
        SUBTREE_DELETE = "subtree_delete"

    @unique
    class ResultCode(IntEnum):
        """LDAP result codes."""

        SUCCESS = 0
        OPERATIONS_ERROR = 1
        PROTOCOL_ERROR = 2
        SIZE_LIMIT_EXCEEDED = 4
        REFERRAL = 10
        NO_SUCH_OBJECT = 32

    @unique
    class ReadSelfState(StrEnum):
        """Whether an accepted account could read its own entry after binding."""

        READABLE = "readable"
        NOT_READABLE = "not_readable"
        UNKNOWN_TIMEOUT = "unknown_timeout"
        UNKNOWN_CUT = "unknown_cut"

    @unique
    class DnLookupStatus(StrEnum):
        """Outcome class of an anonymous DN lookup."""

        FOUND = "found"
        BIND_REFUSED = "bind_refused"
        SEARCH_FAILED = "search_failed"

    @unique
    class ErrorMessage(StrEnum):
        """Closed-set LDAP error message constants."""

        NOT_CONNECTED = "Not connected to LDAP server"
        CONNECTION_FAILED = "Connection failed"
        UNKNOWN_ERROR = "unknown error"
        BIND_CREDENTIALS_REQUIRED = "Account bind requires bind_dn and bind_password"
        MODIFY_ENTRY_WITHOUT_ADDITIONS = "Schema modify entry missing add operations"

    @unique
    class AttributeName(StrEnum):
        """LDAP protocol-level attribute names."""

        ALL_ATTRIBUTES = "*"
        NO_ATTRIBUTES = "1.1"
        OBJECT_CLASS = "objectClass"
        DN = "dn"
        CHANGETYPE = "changetype"
        COMMON_NAME = "cn"

    @unique
    class OperationType(StrEnum):
        """LDAP operation types."""

        ADD = "add"
        MODIFY = "modify"
        DELETE = "delete"
        SEARCH = "search"

    @unique
    class UpsertOperation(StrEnum):
        """Upsert operation types."""

        ADD = "add"
        MODIFY = "modify"
        SKIPPED = "skipped"
        ADDED = "added"
        MODIFIED = "modified"

    @unique
    class SearchScope(StrEnum):
        """LDAP search scopes."""

        BASE = "BASE"
        ONELEVEL = "ONELEVEL"
        SUBTREE = "SUBTREE"

    @unique
    class SearchScopeValue(IntEnum):
        """ldap3-compatible search scope integer values."""

        BASE = 0
        LEVEL = 1
        SUBTREE = 2

    @unique
    class ModifyOperation(IntEnum):
        """ldap3-compatible modify operation integer values."""

        ADD = 0
        DELETE = 1
        REPLACE = 2

    @unique
    class Ldap3SearchScope(StrEnum):
        """ldap3-compatible search scope string values."""

        BASE = "BASE"
        LEVEL = "LEVEL"
        SUBTREE = "SUBTREE"

    @unique
    class Ldap3GetInfo(StrEnum):
        """ldap3-compatible get-info option string values."""

        ALL = "ALL"
        DSA = "DSA"
        NO_INFO = "NO_INFO"
        SCHEMA = "SCHEMA"

    REAL_ATTRIBUTES_ONLY_CONTROL_OID: ClassVar[str] = "2.16.840.1.113730.3.4.17"

    @unique
    class TlsValidation(StrEnum):
        """Peer-certificate validation modes for LDAPS and STARTTLS.

        ``REQUIRED`` verifies the certificate chain and the server hostname.
        ``NONE`` disables both and must be selected explicitly.
        """

        REQUIRED = "required"
        NONE = "none"

    @unique
    class RootDseAttribute(StrEnum):
        """rootDSE query attribute names for server type detection."""

        VENDOR_NAME = "vendorName"
        VENDOR_VERSION = "vendorVersion"
        NAMING_CONTEXTS = "namingContexts"
        SUPPORTED_EXTENSIONS = "supportedExtension"

    NAME: ClassVar[str] = "FLEXT_LDAP"
    VENDOR_STRING_MAX_TOKENS: ClassVar[int] = 2
    DEFAULT_MAX_RETRIES: ClassVar[int] = 5
    DEFAULT_RETRY_DELAY: ClassVar[float] = 1.0
    PORT: ClassVar[int] = 389
    TIMEOUT: ClassVar[int] = FlextLdifConstants.DEFAULT_TIMEOUT_SECONDS
    AUTO_BIND: ClassVar[bool] = True
    AUTO_RANGE: ClassVar[bool] = True
    DEFAULT_BIND_DN: ClassVar[str] = ""
    DEFAULT_BIND_PASSWORD: ClassVar[str] = ""
    DEFAULT_USE_SSL: ClassVar[bool] = False
    DEFAULT_USE_TLS: ClassVar[bool] = False
    ALL_ENTRIES_FILTER: ClassVar[str] = "(objectClass=*)"
    UID_FILTER_TEMPLATE: ClassVar[str] = "(uid={uid})"
    "Equality filter on uid; the value is validated, never escaped, before use."
    FILTER_VALUE_FORBIDDEN_CHARS: ClassVar[frozenset[str]] = frozenset({
        "\\",
        "*",
        "(",
        ")",
        "\x00",
    })
    """Characters RFC 4515 escapes in a filter value; ldap3 never unescapes them.

    A value holding one cannot match what it names, so it is refused instead.
    """
    DN_LOOKUP_SIZE_LIMIT: ClassVar[int] = 2
    "Two answers are enough to tell a unique uid from an ambiguous one."
    UNKNOWN_CATEGORY: ClassVar[str] = "unknown"
    EXAMPLE_BASE_DN: ClassVar[str] = "dc=example,dc=com"
    MULTI_PHASE_PARAM_COUNT: ClassVar[int] = 5
    SINGLE_PHASE_PARAM_COUNT: ClassVar[int] = 4
    DN_TRUNCATION_LENGTH: ClassVar[int] = 100
    BATCH_SIZE: ClassVar[int] = 100
    MAX_OUTSTANDING_SEARCHES: ClassVar[int] = 64
    """Searches pipelined on the one connection before the oldest is awaited."""

    VALID_STATUSES: ClassVar[frozenset[Status]] = frozenset({
        Status.PENDING,
        Status.RUNNING,
        Status.COMPLETED,
        Status.FAILED,
    })

    PARTIAL_SUCCESS_CODES: ClassVar[frozenset[ResultCode]] = frozenset({
        ResultCode.SUCCESS,
        ResultCode.REFERRAL,
    })

    ENTRY_ALREADY_EXISTS_RE: ClassVar[t.RegexPattern] = re.compile(
        r"entry already exists|already exists|entryalreadyexists|ldap_already_exists",
        re.IGNORECASE,
    )

    NO_SUCH_OBJECT_RE: ClassVar[t.RegexPattern] = re.compile(
        r"nosuchobject|no such object",
        re.IGNORECASE,
    )

    OPERATION_SUCCESS_MESSAGES: ClassVar[Mapping[OperationType, str]] = (
        MappingProxyType({
            OperationType.ADD: "Entry added successfully",
            OperationType.MODIFY: "Entry modified successfully",
            OperationType.DELETE: "Entry deleted successfully",
            OperationType.SEARCH: "Search completed successfully",
        })
    )
    "Per-operation success messages used by the ldap3 operation executor."

    OPERATION_FAILURE_PREFIXES: ClassVar[Mapping[OperationType, str]] = (
        MappingProxyType({
            OperationType.ADD: "Add failed",
            OperationType.MODIFY: "Modify failed",
            OperationType.DELETE: "Delete failed",
            OperationType.SEARCH: "Search failed",
        })
    )
    "Per-operation error message prefixes used by the ldap3 operation executor."

    EXC_CONNECTION: ClassVar[tuple[type[Exception], ...]] = (
        *FlextLdifConstants.EXC_BROAD_IO_TYPE,
        _Ldap3LDAPException,
    )
    "Boundary catch for ldap3 connect/bind: c.EXC_BROAD_IO_TYPE plus LDAPException."

    EXC_TIMEOUT: ClassVar[tuple[type[Exception], ...]] = (
        TimeoutError,
        _Ldap3ResponseTimeoutError,
    )
    "No answer within the configured timeout; checked before EXC_CONNECTION."

    DEFAULT_SCOPE: ClassVar[SearchScope] = SearchScope.SUBTREE

    DEFAULT_TLS_VALIDATION: ClassVar[TlsValidation] = TlsValidation.REQUIRED
    "Certificate validation applied whenever LDAPS or STARTTLS is enabled."

    PEM_CERTIFICATE_PATTERN: ClassVar[str] = (
        r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----"
    )
    "PEM text holding at least one certificate block, as accepted for an in-memory CA."

    TLS_VERIFY_MODE_BY_VALIDATION: ClassVar[Mapping[TlsValidation, ssl.VerifyMode]] = (
        MappingProxyType({
            TlsValidation.REQUIRED: ssl.CERT_REQUIRED,
            TlsValidation.NONE: ssl.CERT_NONE,
        })
    )
    "Map each TLS validation mode to the stdlib peer verification mode."

    LDAP3_SCOPE_BY_SEARCH_SCOPE: ClassVar[
        Mapping[
            SearchScope,
            SearchScopeValue,
        ]
    ] = MappingProxyType({
        SearchScope.BASE: (SearchScopeValue.BASE),
        SearchScope.ONELEVEL: (SearchScopeValue.LEVEL),
        SearchScope.SUBTREE: (SearchScopeValue.SUBTREE),
    })

    DEFAULT_TYPE: ClassVar[FlextLdifConstants.Ldif.ServerTypes] = (
        FlextLdifConstants.Ldif.ServerTypes.RFC
    )

    ROOT_DSE_DETECTION_ORDER: ClassVar[Sequence[str]] = (
        FlextLdifConstants.Ldif.ServerTypes.OPENLDAP.value,
        FlextLdifConstants.Ldif.ServerTypes.OID.value,
        FlextLdifConstants.Ldif.ServerTypes.OUD.value,
        FlextLdifConstants.Ldif.ServerTypes.AD.value,
        FlextLdifConstants.Ldif.ServerTypes.DS389.value,
    )

    ROOT_DSE_EXTENSION_MARKERS: ClassVar[Mapping[str, frozenset[str]]] = (
        MappingProxyType({
            FlextLdifConstants.Ldif.ServerTypes.OPENLDAP.value: frozenset({"openldap"}),
            FlextLdifConstants.Ldif.ServerTypes.OID.value: frozenset({"oracle", "oid"}),
            FlextLdifConstants.Ldif.ServerTypes.OUD.value: frozenset({"oud"}),
            FlextLdifConstants.Ldif.ServerTypes.AD.value: frozenset({
                "microsoft",
                "windows",
            }),
            FlextLdifConstants.Ldif.ServerTypes.DS389.value: frozenset({
                "389",
                "dirsrv",
            }),
        })
    )

    ROOT_DSE_CONTEXT_MARKERS: ClassVar[Mapping[str, frozenset[str]]] = (
        MappingProxyType({
            FlextLdifConstants.Ldif.ServerTypes.OID.value: frozenset({"oracle"}),
            FlextLdifConstants.Ldif.ServerTypes.AD.value: frozenset({
                "microsoft",
                "windows",
            }),
        })
    )

    ROOT_DSE_VENDOR_REQUIRED_MARKERS: ClassVar[Mapping[str, frozenset[str]]] = (
        MappingProxyType({
            FlextLdifConstants.Ldif.ServerTypes.OUD.value: frozenset({
                "oracle",
                "unified directory",
            }),
            FlextLdifConstants.Ldif.ServerTypes.OID.value: frozenset({"oracle"}),
            FlextLdifConstants.Ldif.ServerTypes.OPENLDAP.value: frozenset(),
            FlextLdifConstants.Ldif.ServerTypes.AD.value: frozenset(),
            FlextLdifConstants.Ldif.ServerTypes.DS389.value: frozenset(),
        })
    )

    ROOT_DSE_VENDOR_ANY_MARKERS: ClassVar[Mapping[str, frozenset[str]]] = (
        MappingProxyType({
            FlextLdifConstants.Ldif.ServerTypes.OID.value: frozenset({
                "internet directory",
                "oid",
                "corporation",
            }),
            FlextLdifConstants.Ldif.ServerTypes.OPENLDAP.value: frozenset({"openldap"}),
            FlextLdifConstants.Ldif.ServerTypes.AD.value: frozenset({
                "microsoft",
                "active directory",
            }),
            FlextLdifConstants.Ldif.ServerTypes.DS389.value: frozenset({
                "389",
                "dirsrv",
            }),
        })
    )

    ROOT_DSE_VENDOR_EXCLUDED_MARKERS: ClassVar[Mapping[str, frozenset[str]]] = (
        MappingProxyType({
            FlextLdifConstants.Ldif.ServerTypes.OID.value: frozenset({
                "unified directory",
            }),
        })
    )

    ROOT_DSE_VENDOR_MAX_TOKENS: ClassVar[Mapping[str, int]] = MappingProxyType({
        FlextLdifConstants.Ldif.ServerTypes.OID.value: VENDOR_STRING_MAX_TOKENS,
    })


__all__: list[str] = ["FlextLdapConstantsBase"]
