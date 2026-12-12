"""LDAP client and adapter protocol contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Protocol, Self, runtime_checkable

from flext_ldap._protocols import FlextLdapProtocolsService

if TYPE_CHECKING:
    import types

    from flext_ldap import p, t


class FlextLdapProtocolsClient:
    """LDAP client protocol contracts composed into ``p.Ldap``."""

    @runtime_checkable
    class LdapClient(Protocol):
        """Protocol for LDAP clients that support CRUD operations."""

        @property
        def is_connected(self) -> bool:
            """Whether client is connected.

            Returns:
                True if connected, False otherwise

            """
            ...

        def add(
            self,
            entry: p.Ldif.Entry,
        ) -> p.Result[p.Ldap.OperationResult]:
            """Add LDAP entry.

            Args:
                entry: Entry model to add

            Returns:
                Result containing OperationResult

            """
            ...

        def batch_upsert(
            self,
            entries: Sequence[p.Ldif.Entry],
            *,
            progress_callback: t.Ldap.LdapProgressCallback | None = None,
            stop_on_error: bool = False,
        ) -> p.Result[p.Ldap.LdapBatchStats]:
            """Upsert multiple entries and report canonical batch statistics.

            Args:
                entries: LDIF entries to add or update.
                progress_callback: Optional callback invoked per entry with
                    ``(current, total, dn, stats)``.
                stop_on_error: Halt the batch on the first failure.

            Returns:
                Result containing LdapBatchStats with per-entry counters.

            """
            ...

        def delete_subtree(
            self,
            dn: str | p.Ldif.DN,
        ) -> p.Result[p.Ldap.SubtreeDeleteResult]:
            """Delete an entry and its descendants, deepest-first.

            Args:
                dn: Distinguished name of the subtree root to delete.

            Returns:
                Result containing SubtreeDeleteResult with per-entry
                outcomes.

            """
            ...

        def supports_control(self, oid: str) -> p.Result[bool]:
            """Read native advertised Root DSE control capabilities."""
            ...

        def is_user_attribute(self, attribute: str) -> p.Result[bool]:
            """Read the native schema USAGE needed for an ambiguous projection."""
            ...

        def rdn_filter(self, dns: t.StrSequence) -> p.Result[str]:
            """Build the native grouped RDN filter."""
            ...

        @staticmethod
        def no_such_object_error(error_message: str) -> bool:
            """Identify the legal LDAP 32 absence in a failed read."""
            ...

        def serialize_upsert_operations(
            self, operations: Sequence[p.Ldap.UpsertOperation]
        ) -> p.Result[list[t.JsonDict]]:
            """Serialize private native plan snapshots through the LDIF writer."""
            ...

        def plan_upsert(
            self,
            entries: Sequence[p.Ldif.Entry],
            *,
            planned_entries: Sequence[p.Ldif.Entry] = (),
        ) -> p.Result[p.Ldap.UpsertPlan]:
            """Classify entries for upsert without writing (dry plan).

            Args:
                entries: LDIF entries to classify against current state.
                planned_entries: Explicit ADD state declared by prior planning phases.

            Returns:
                Result containing UpsertPlan with per-entry actions.

            """
            ...

        def find_entry(
            self,
            dn: str,
            *,
            attributes: Sequence[str] | None = None,
        ) -> p.Result[p.Ldap.SearchResult]:
            """Read one entry by DN; an absent entry is an empty result.

            Args:
                dn: Distinguished name of the entry to read.
                attributes: Optional attribute names to restrict the read.

            Returns:
                Result containing SearchResult with zero or one entry.

            """
            ...

        def connect(
            self,
            connection_config: p.Ldap.ConnectionConfig,
            *,
            auto_retry: bool = False,
            max_retries: int = 1,
            retry_delay: float = 0.0,
            **kwargs: t.Scalar,
        ) -> p.Result[bool]:
            """Connect to LDAP server.

            Args:
                connection_config: Validated connection configuration
                    (host, port, bind DN, TLS options) for this server.
                auto_retry: Reconnect automatically when the bind fails
                    transiently.
                max_retries: Maximum bind attempts when ``auto_retry`` is
                    enabled.
                retry_delay: Delay in seconds between bind attempts.
                **kwargs: Additional implementation-specific options.

            Returns:
                Result[bool] indicating connection success or failure

            """
            ...

        def bind_account(
            self,
            connection_config: p.Ldap.ConnectionConfig,
            *,
            read_self: bool = False,
        ) -> p.Result[p.Ldap.BindAnswer]:
            """Bind one account and return the server answer as data.

            Args:
                connection_config: Target, TLS policy, timeout and the account
                    ``bind_dn`` and ``bind_password``.
                read_self: Base-search the bind DN on the same connection after
                    an accepted bind and report the readability state.

            Returns:
                Result with the bind answer (a refusal is an answer); typed
                connection and timeout failures preserve the native cause.

            """
            ...

        def lookup_dn(
            self,
            connection_config: p.Ldap.ConnectionConfig,
            base_dn: str,
            uid: str,
        ) -> p.Result[p.Ldap.DnLookup]:
            """Resolve the DNs of ``uid`` below ``base_dn`` anonymously, as data.

            Args:
                connection_config: Target, TLS policy and timeout.
                base_dn: Subtree root of the search.
                uid: ``uid`` value; one holding a backslash, ``*``, a parenthesis
                    or NUL is refused before any connection.

            Returns:
                Result with the DNs found, the refused anonymous bind or the
                search failure; an unsafe uid and transport failures are
                typed failures.

            """
            ...

        def __enter__(self) -> Self:
            """Enter the LDAP client context manager."""
            ...

        def __exit__(
            self,
            exc_type: type[BaseException] | None,
            exc_val: BaseException | None,
            exc_tb: types.TracebackType | None,
        ) -> None:
            """Exit the LDAP client context manager and release resources."""
            ...

        def disconnect(
            self,
        ) -> None:
            """Disconnect from LDAP server and release resources."""
            ...

        def delete(
            self,
            dn: str | p.Ldif.DN,
        ) -> p.Result[p.Ldap.OperationResult]:
            """Delete LDAP entry.

            Args:
                dn: Distinguished name of entry to delete

            Returns:
                Result containing OperationResult

            """
            ...

        def execute(
            self,
            **kwargs: t.Scalar,
        ) -> p.Result[p.Ldap.SearchResult]:
            """Execute health check or default operation.

            Args:
                **kwargs: Additional keyword arguments
                    (flexible types for extensibility)

            Returns:
                Result containing SearchResult

            """
            ...

        def modify(
            self,
            dn: str | p.Ldif.DN,
            changes: t.Ldap.LdapModifyChanges,
        ) -> p.Result[p.Ldap.OperationResult]:
            """Modify LDAP entry.

            Args:
                dn: Distinguished name of entry to modify
                changes: Modification changes in ldap3 format

            Returns:
                Result containing OperationResult

            """
            ...

        def search(
            self,
            search_options: p.Ldap.SearchOptions,
            server_type: str = "rfc",
        ) -> p.Result[p.Ldap.SearchResult]:
            """Perform LDAP search operation.

            Args:
                search_options: Search configuration (required)
                server_type: LDAP server type for parsing (default: RFC)

            Returns:
                Result containing SearchResult with Entry models

            """
            ...

        def search_many(
            self,
            searches: Sequence[p.Ldap.SearchOptions],
            server_type: str = "rfc",
        ) -> p.Result[Sequence[p.Result[p.Ldap.SearchResult]]]:
            """Pipeline independent searches on the one connection.

            Args:
                searches: Search configurations, read in this order
                server_type: LDAP server type for parsing (default: RFC)

            Returns:
                One SearchResult outcome per request, or the connection failure

            """
            ...

    @runtime_checkable
    class LdapAdapter(Protocol):
        """Protocol for LDAP adapters.

        Contract consumed by adapter hosts (DIP): signatures mirror the
        concrete ldap3 adapter so services depend on this protocol while
        the adapters package remains the sole owner of ldap3 imports.
        """

        @property
        def is_connected(self) -> bool:
            """Whether adapter is connected."""
            ...

        @property
        def connection(self) -> FlextLdapProtocolsService.Ldap3Connection | None:
            """The active ldap3 connection when one exists."""
            ...

        def supports_control(self, oid: str) -> p.Result[bool]:
            """Read native advertised Root DSE control capabilities."""
            ...

        def root_dse(
            self, attributes: t.StrSequence
        ) -> p.Result[t.Ldap.OperationAttributes]:
            """Read the requested Root DSE attributes on the bound connection."""
            ...

        def is_user_attribute(self, attribute: str) -> p.Result[bool]:
            """Read the native schema USAGE needed for an ambiguous projection."""
            ...

        def rdn_filter(self, dns: t.StrSequence) -> p.Result[str]:
            """Build the native grouped RDN filter."""
            ...

        def connect(
            self,
            settings: p.Ldap.ConnectionConfig,
        ) -> p.Result[bool]:
            """Establish the ldap3 server/connection pair and verify bind.

            Args:
                settings: Validated connection configuration for the server.

            Returns:
                Result[bool] indicating connection success or failure.

            """
            ...

        def disconnect(self) -> None:
            """Close any active adapter connection."""
            ...

        @staticmethod
        def add(
            entry: p.Ldif.Entry,
        ) -> p.Result[p.Ldap.OperationResult]:
            """Add LDAP entry, returning the operation result.

            Args:
                entry: Entry model to add.

            Returns:
                Result containing OperationResult.

            """
            ...

        @staticmethod
        def delete(
            dn: str | p.Ldif.DN,
        ) -> p.Result[p.Ldap.OperationResult]:
            """Delete LDAP entry, returning the operation result.

            Args:
                dn: Distinguished name of the entry to delete.

            Returns:
                Result containing OperationResult.

            """
            ...

        @staticmethod
        def modify(
            dn: str | p.Ldif.DN,
            changes: t.Ldap.OperationChanges,
        ) -> p.Result[p.Ldap.OperationResult]:
            """Modify LDAP entry, returning the operation result.

            Args:
                dn: Distinguished name of the entry to delete.
                changes: Modification changes in ldap3 format.

            Returns:
                Result containing OperationResult.

            """
            ...

        @staticmethod
        def search_many(
            searches: Sequence[p.Ldap.SearchOptions],
            server_type: str = "rfc",
        ) -> p.Result[Sequence[p.Result[p.Ldap.SearchResult]]]:
            """Pipeline LDAP searches, returning one outcome per request.

            Args:
                searches: Search configurations (base, filter, scope).
                server_type: LDAP server type for result parsing.

            Returns:
                One SearchResult outcome per request, or the connection failure.

            """
            ...


__all__: list[str] = ["FlextLdapProtocolsClient"]
