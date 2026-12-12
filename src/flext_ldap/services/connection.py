"""LDAP connection lifecycle MRO mixin.

Encapsulates connection creation, binding, and teardown while delegating the
protocol surface to :class:`~flext_ldap.adapters.ldap3.FlextLdapLdap3Adapter`. The
mixin keeps retries and optional heuristic server detection close to the
connection so the composed facade interacts with a single, typed entry point.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import override

from flext_ldif import r

from flext_ldap.adapters import FlextLdapAdapterHost
from flext_ldap.constants import c
from flext_ldap.models import m
from flext_ldap.protocols import p
from flext_ldap.typings import t
from flext_ldap.utilities import u


class FlextLdapConnection(FlextLdapAdapterHost[p.Ldap.SearchResult]):
    """Manage the LDAP connection lifecycle as an MRO mixin.

    Wraps ``FlextLdapLdap3Adapter`` to create/bind connections, optionally
    retry transient errors, and perform lightweight server detection after a
    successful bind. Adapter is initialized lazily on first ``connect()`` call.
    """

    def connect(
        self,
        connection_config: p.Ldap.ConnectionConfig,
        *,
        auto_retry: bool = False,
        max_retries: int = c.Ldap.DEFAULT_MAX_RETRIES,
        retry_delay: float = c.Ldap.DEFAULT_RETRY_DELAY,
        **kwargs: t.Scalar,
    ) -> p.Result[bool]:
        """Establish an LDAP connection with optional automatic retry.

        Args:
            connection_config: Connection settings, either a typed
                ``m.Ldap.ConnectionConfig`` or a mapping validated into one.
            auto_retry: When ``True``, retry transient bind failures.
            max_retries: Maximum number of connection attempts.
            retry_delay: Delay in seconds between retry attempts.
            **kwargs: Accepted for signature compatibility; ignored.

        Returns:
            The resulting ``p.Result[bool]``, ``True`` when the connection is
            bound and server detection succeeded.

        """
        _ = kwargs
        adapter = self._ensure_adapter()
        concrete_config = (
            connection_config
            if isinstance(connection_config, m.Ldap.ConnectionConfig)
            else m.Ldap.ConnectionConfig.model_validate(connection_config)
        )

        def connect_once() -> p.Result[bool]:
            """Attempt a single adapter connection without retry.

            Returns:
                The resulting ``p.Result[bool]`` for the single attempt.

            """
            connect_result = adapter.connect(concrete_config)
            if connect_result.success:
                return r[bool].ok(value=connect_result.value)
            return r[bool].fail(connect_result.error)

        result: p.Result[bool] = (
            u.retry(
                operation=connect_once,
                max_attempts=max_retries,
                delay_seconds=retry_delay,
            )
            if auto_retry
            else adapter.connect(concrete_config)
        )
        if result.success:
            try:
                self._detect_server_type()
            except (
                ValueError,
                TypeError,
                AttributeError,
                OSError,
                RuntimeError,
                ImportError,
            ) as exc:
                return r[bool].fail_op("Server detection", exc)
            return r[bool].ok(value=True)
        return result

    @staticmethod
    def bind_account(
        connection_config: p.Ldap.ConnectionConfig,
        *,
        read_self: bool = False,
    ) -> p.Result[p.Ldap.BindAnswer]:
        """Bind one account on its own connection and return the server answer.

        The bind owns a short-lived connection: it does not touch the shared
        adapter, never reads the rootDSE or schema, and never detects the
        server type. A refusal (for example code 49 or 53) is a successful
        answer with ``accepted=False``; a timeout and any other transport
        failure (peer drop before an LDAP response, refused or unreachable
        socket, TLS error) fail with a typed causal exception that preserves
        the native one.

        Args:
            connection_config: Target, TLS policy (``ca_certs_file`` or the
                in-memory ``ca_certs_data``), timeout and the ``bind_dn`` and
                ``bind_password`` of the account.
            read_self: After an accepted bind, base-search the bind DN on the
                same connection; the answer's ``read_self`` is ``readable``,
                ``not_readable``, ``unknown_timeout`` or ``unknown_cut``.

        Returns:
            The ``p.Result[p.Ldap.BindAnswer]``; failure carries
            ``FlextConnectionError`` (peer disconnect or other transport failure) or
            ``FlextTimeoutError`` (timeout) as its exception.

        """
        concrete_config = (
            connection_config
            if isinstance(connection_config, m.Ldap.ConnectionConfig)
            else m.Ldap.ConnectionConfig.model_validate(connection_config)
        )
        if not concrete_config.bind_dn or not concrete_config.bind_password:
            return r[p.Ldap.BindAnswer].fail(
                str(c.Ldap.ErrorMessage.BIND_CREDENTIALS_REQUIRED),
                error_code=c.ErrorCode.VALIDATION_ERROR,
            )
        return u.Ldap.bind_account(
            concrete_config,
            user=concrete_config.bind_dn,
            password=concrete_config.bind_password,
            read_self=read_self,
        )

    @staticmethod
    def lookup_dn(
        connection_config: p.Ldap.ConnectionConfig,
        base_dn: str,
        uid: str,
    ) -> p.Result[p.Ldap.DnLookup]:
        """Resolve the DNs of ``uid`` below ``base_dn`` with an anonymous bind.

        The lookup owns a short-lived connection and never reads the rootDSE
        or schema nor detects the server type. The answer is data: the DNs
        found (none, one or two), the refused anonymous bind (code and
        description), or the search failure after the bind. Transport
        failures (timeout, peer drop, TLS) fail with a typed causal exception.

        Args:
            connection_config: Target, TLS policy and timeout; credentials are
                ignored.
            base_dn: Subtree root of the search.
            uid: Value of the ``uid`` attribute; one holding a backslash, ``*``,
                a parenthesis or NUL is refused before any connection.

        Returns:
            The ``p.Result[p.Ldap.DnLookup]``.

        """
        concrete_config = (
            connection_config
            if isinstance(connection_config, m.Ldap.ConnectionConfig)
            else m.Ldap.ConnectionConfig.model_validate(connection_config)
        )
        return u.Ldap.lookup_dn(concrete_config, base_dn=base_dn, uid=uid)

    def disconnect(self) -> None:
        """Close the active LDAP connection if present."""
        if self._adapter is not None:
            self._adapter.disconnect()
        self._server_type = c.Ldap.DEFAULT_TYPE

    @override
    def execute(self, **kwargs: t.Scalar) -> p.Result[p.Ldap.SearchResult]:
        """Execute service health check.

        Returns:
            The resulting ``p.Result[p.Ldap.SearchResult]``.

        """
        _ = kwargs
        if self.is_connected:
            return r[p.Ldap.SearchResult].ok(
                m.Ldap.SearchResult(
                    entries=[],
                    search_options=m.Ldap.SearchOptions(
                        base_dn=c.Ldap.EXAMPLE_BASE_DN,
                        filter_str=c.Ldap.ALL_ENTRIES_FILTER,
                    ),
                ),
            )
        return r[p.Ldap.SearchResult].fail(str(c.Ldap.ErrorMessage.NOT_CONNECTED))

    def _detect_server_type(self) -> None:
        """Detect LDAP server type after successful connection.

        Raises:
            RuntimeError: If the rootDSE read fails on the bound connection.

        """
        root_dse = self._ensure_adapter().root_dse([
            c.Ldap.AttributeName.ALL_ATTRIBUTES
        ])
        if root_dse.failure:
            error_message = f"Failed to query rootDSE: {root_dse.error}"
            raise RuntimeError(error_message)
        self._server_type = u.Ldap.detect_from_root_dse(root_dse.value)
        self.logger.info(
            "Server type detected automatically",
            operation=c.Ldap.OperationName.CONNECT,
            detected_server_type=self._server_type,
        )


__all__: list[str] = ["FlextLdapConnection"]
