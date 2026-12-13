"""LDAP connection service and operations protocol contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from flext_ldif import FlextLdifProtocols

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from flext_ldap import p, t
    from flext_ldap._protocols import FlextLdapProtocolsLdap


class FlextLdapProtocolsService:
    """LDAP service protocol contracts composed into ``p.Ldap``."""

    @runtime_checkable
    class LdapConnection(Protocol):
        """Protocol for LDAP connection services.

        This protocol defines the interface for LDAP connection services used
        by operations services to break circular imports.
        Uses structural types for type safety without importing models.
        """

        @property
        def is_connected(self) -> bool:
            """Whether connection is active.

            Returns:
                True if connected, False otherwise

            """
            ...

        @staticmethod
        def connect(
            connection_config: FlextLdapProtocolsLdap.ConnectionConfig,
            *,
            auto_retry: bool = False,
            max_retries: int = 3,
            retry_delay: float = 1.0,
        ) -> FlextLdifProtocols.Result[bool]:
            """Connect using the public LDAP connection service contract.

            Args:
                connection_config: Validated connection configuration for
                    the target server.
                auto_retry: Retry transient bind failures automatically.
                max_retries: Maximum connection attempts when retrying.
                retry_delay: Delay in seconds between attempts.

            Returns:
                Result[bool] indicating connection success or failure.

            """
            ...

        @staticmethod
        def disconnect() -> None:
            """Disconnect from LDAP server.

            Closes the connection and releases resources.
            Safe to call multiple times.

            """
            ...

        @staticmethod
        def execute() -> FlextLdifProtocols.Result[FlextLdapProtocolsLdap.SearchResult]:
            """Run the connection service health check/default operation."""
            ...

    @runtime_checkable
    class LdapOperations(Protocol):
        """Protocol for LDAP operations services consumed by split handlers.

        Contract injected into the upsert and subtree-delete handlers:
        handlers declare only the members they delegate to, keeping the
        operations service substitutable (DIP) without a concrete import.
        """

        def supports_control(self, oid: str) -> p.Result[bool]:
            """Read the native Root DSE advertised control capability."""
            ...

        def search_many(
            self,
            searches: Sequence[FlextLdapProtocolsLdap.SearchOptions],
        ) -> p.Result[Sequence[p.Result[p.Ldap.SearchResult]]]:
            """Pipeline independent searches, one outcome per request in order."""
            ...

        def is_user_attribute(self, attribute: str) -> p.Result[bool]:
            """Resolve native schema usage for a declared comparison effect."""
            ...

        def rdn_filter(self, dns: t.StrSequence) -> p.Result[str]:
            """Build the native grouped RDN request filter."""
            ...

        @staticmethod
        def no_such_object_error(error_message: str) -> bool:
            """Identify a genuine LDAP 32 absence in a failed read."""
            ...

        @property
        def logger(self) -> FlextLdifProtocols.Logger:
            """Logger for operation traceability."""
            ...

        @staticmethod
        def already_exists_error(error_message: str) -> bool:
            """Whether the error message indicates an existing entry.

            Args:
                error_message: Raw error text to inspect.

            Returns:
                True when the message maps to an entry-already-exists
                condition.

            """
            ...

        def find_entry(
            self,
            dn: str,
        ) -> FlextLdifProtocols.Result[p.Ldap.SearchResult]:
            """Read one entry by DN; an absent entry is an empty result.

            Args:
                dn: Distinguished name of the entry to read.

            Returns:
                Result containing SearchResult with zero or one entry.

            """
            ...

        def add(
            self,
            entry: FlextLdifProtocols.Ldif.Entry,
        ) -> FlextLdifProtocols.Result[p.Ldap.OperationResult]:
            """Add an LDAP entry, returning the operation result.

            Args:
                entry: LDIF entry to add.

            Returns:
                Result containing OperationResult.

            """
            ...

        def modify(
            self,
            dn: str,
            changes: t.Ldap.OperationChanges,
        ) -> FlextLdifProtocols.Result[p.Ldap.OperationResult]:
            """Modify an LDAP entry with the provided change set.

            Args:
                dn: Distinguished name of the entry to modify.
                changes: Modification changes in ldap3 format.

            Returns:
                Result containing OperationResult.

            """
            ...

        def delete(
            self,
            dn: str,
        ) -> FlextLdifProtocols.Result[p.Ldap.OperationResult]:
            """Delete an LDAP entry identified by DN.

            Args:
                dn: Distinguished name of the entry to delete.

            Returns:
                Result containing OperationResult.

            """
            ...

        def search(
            self,
            search_options: FlextLdapProtocolsLdap.SearchOptions,
        ) -> FlextLdifProtocols.Result[p.Ldap.SearchResult]:
            """Perform an LDAP search, returning the search result.

            Args:
                search_options: Search configuration (base, filter, scope).

            Returns:
                Result containing SearchResult with Entry models.

            """
            ...

    @runtime_checkable
    class Ldap3Tls(Protocol):
        """Structural contract for the TLS policy carried by an ldap3 server."""

        @property
        def validate(self) -> int:
            """The stdlib peer verification mode (``ssl.VerifyMode`` value)."""
            ...

        @property
        def ca_certs_file(self) -> str | None:
            """The trusted CA bundle path, or ``None`` for the system store."""
            ...

        @property
        def ca_certs_data(self) -> str | None:
            """The trusted CA bundle text held in memory."""
            ...

        @property
        def sni(self) -> str | None:
            """The server name sent through Server Name Indication."""
            ...

        @property
        def valid_names(self) -> list[str] | None:
            """Additional certificate names accepted by the hostname check."""
            ...

    @runtime_checkable
    class Ldap3TlsServer(FlextLdifProtocols.Ldif.Ldap3Server, Protocol):
        """ldap3 server contract exposing its TLS policy."""

        @property
        def tls(self) -> FlextLdapProtocolsService.Ldap3Tls | None:
            """The TLS policy, present whenever LDAPS or StartTLS is enabled."""
            ...

    @runtime_checkable
    class Ldap3Connection(FlextLdifProtocols.Ldif.Ldap3Connection, Protocol):
        """Structural contract for ldap3-compatible connection objects.

        Extends the base contract from ``flext-ldif`` with LDAP-specific
        additional members (``server``, ``result``, ``start_tls``) required
        by the connection manager and operation executor adapters.
        """

        @property
        def response(self) -> Sequence[t.Ldap.Ldap3SearchResponse] | None:
            """Native response records of the last search, ``None`` before any."""
            ...

        @property
        def server(self) -> FlextLdifProtocols.Ldif.Ldap3Server:
            """The ldap3 server bound to this connection."""
            ...

        @property
        def result(self) -> t.JsonMapping | None:
            """The last LDAP operation result payload."""
            ...

        @property
        def start_tls(self) -> Callable[..., bool]:
            """The callable implementing STARTTLS negotiation."""
            ...

        @property
        def get_response(
            self,
        ) -> Callable[..., tuple[Sequence[t.Ldap.Ldap3SearchResponse], t.JsonMapping]]:
            """The ASYNC-strategy wait returning one request's response and result."""
            ...


__all__: list[str] = ["FlextLdapProtocolsService"]
