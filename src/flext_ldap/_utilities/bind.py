"""LDAP short-lived exchanges: account bind and anonymous DN lookup.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import cast

import ldap3
from flext_ldif import e, r
from ldap3.utils.conv import escape_filter_chars

import flext_ldap
from flext_ldap import _utilities, m, p
from flext_ldap._utilities import FlextLdapUtilitiesBase


class FlextLdapUtilitiesBind(FlextLdapUtilitiesBase):
    """Exchanges on their own connection that report the server answer."""

    @staticmethod
    def bind_account(
        settings: p.Ldap.ConnectionConfig,
        *,
        user: str,
        password: str,
        read_self: bool = False,
    ) -> p.Result[p.Ldap.BindAnswer]:
        """Bind ``user`` once and return the server answer, refusal included.

        The server is never inspected: no schema, no rootDSE, no detection.
        ``settings.timeout`` bounds connect and every response wait. A refused
        bind is a normal answer; transport failures (peer drop, timeout, TLS)
        fail with a typed causal exception that preserves the native one.
        ``read_self`` adds one base read of the account's own entry after an
        accepted bind.

        Returns:
            The ``p.Result[p.Ldap.BindAnswer]``.

        """

        def exchange(connection: ldap3.Connection) -> p.Result[p.Ldap.BindAnswer]:
            _ = connection.bind(read_server_info=False)
            answer = FlextLdapUtilitiesBind._parse_answer(connection, user)
            if read_self and answer.accepted:
                answer = FlextLdapUtilitiesBind._read_self(connection, answer, user)
            return r[p.Ldap.BindAnswer].ok(value=answer)

        return FlextLdapUtilitiesBind._exchange(
            settings, user=user, password=password, exchange=exchange
        )

    @staticmethod
    def lookup_dn(
        settings: p.Ldap.ConnectionConfig,
        *,
        base_dn: str,
        attribute: str,
        value: str,
    ) -> p.Result[Sequence[str]]:
        """Find the DNs matching one attribute value by an anonymous search.

        The connection is anonymous: ``bind_dn`` and ``bind_password`` are
        not sent. At most two DNs are asked for, enough to tell a unique match from
        an ambiguous one.

        Returns:
            The DNs found; a refused anonymous bind or a failed search is a
            failure naming the LDAP code.

        """

        def exchange(connection: ldap3.Connection) -> p.Result[Sequence[str]]:
            if not connection.bind(read_server_info=False):
                return FlextLdapUtilitiesBind._refused(
                    connection, "Anonymous bind refused"
                )
            _ = connection.search(
                base_dn,
                f"({escape_filter_chars(attribute)}={escape_filter_chars(value)})",
                search_scope=ldap3.SUBTREE,
                attributes=[flext_ldap.c.Ldap.AttributeName.NO_ATTRIBUTES],
                size_limit=2,
            )
            found = tuple(
                str(item["dn"])
                for item in connection.response or []
                if item.get("type") == flext_ldap.c.Ldap.SEARCH_ENTRY_TYPE
            )
            code = (connection.result or {}).get("result")
            ambiguous = (
                code == flext_ldap.c.Ldap.ResultCode.SIZE_LIMIT_EXCEEDED
                and len(found) > 1
            )
            if code != flext_ldap.c.Ldap.ResultCode.SUCCESS and not ambiguous:
                return FlextLdapUtilitiesBind._refused(
                    connection, "Anonymous search failed"
                )
            return r[Sequence[str]].ok(value=found[:2])

        return FlextLdapUtilitiesBind._exchange(
            settings, user=None, password=None, exchange=exchange
        )

    @staticmethod
    def _exchange[TValue](
        settings: p.Ldap.ConnectionConfig,
        *,
        user: str | None,
        password: str | None,
        exchange: Callable[[ldap3.Connection], p.Result[TValue]],
    ) -> p.Result[TValue]:
        """Run ``exchange`` on its own connection and always release it.

        Returns:
            The exchange result, or a typed transport failure.

        """
        server = _utilities.FlextLdapUtilitiesServer.create_connection_server(
            settings,
            get_info=flext_ldap.c.Ldap.Ldap3GetInfo.NO_INFO,
        )
        connection = ldap3.Connection(
            cast(ldap3.Server, server),
            user=user,
            password=password,
            auto_bind=False,
            check_names=False,
            raise_exceptions=False,
            auto_referrals=False,
            receive_timeout=settings.timeout,
        )
        try:
            FlextLdapUtilitiesBind._open(connection, settings)
            outcome = exchange(connection)
        except flext_ldap.c.Ldap.EXC_TIMEOUT as timeout_error:
            return FlextLdapUtilitiesBind._timeout_result(
                connection,
                settings,
                timeout_error,
            )
        except flext_ldap.c.Ldap.EXC_CONNECTION as connection_error:
            return FlextLdapUtilitiesBind._disconnect_result(
                connection,
                settings,
                connection_error,
            )
        except BaseException as failure:
            FlextLdapUtilitiesBind._release(connection, failure)
            raise
        FlextLdapUtilitiesBind._release(connection, None)
        return outcome

    @staticmethod
    def _read_self(
        connection: ldap3.Connection,
        answer: m.Ldap.BindAnswer,
        user: str,
    ) -> m.Ldap.BindAnswer:
        """Base-read the bound account's own entry.

        A cut or silent read never turns the accepted bind into a failure: it is
        reported in ``self_read_error``.

        Returns:
            The answer carrying what the own-entry read showed.

        """
        try:
            _ = connection.search(
                user,
                flext_ldap.c.Ldap.ALL_ENTRIES_FILTER,
                search_scope=ldap3.BASE,
                attributes=[flext_ldap.c.Ldap.AttributeName.NO_ATTRIBUTES],
                size_limit=1,
            )
        except flext_ldap.c.Ldap.EXC_TIMEOUT:
            return answer.model_copy(update={"self_read_error": "timeout"})
        except flext_ldap.c.Ldap.EXC_CONNECTION:
            return answer.model_copy(update={"self_read_error": "connection cut"})
        result = connection.result or {}
        if result.get("result") not in {
            flext_ldap.c.Ldap.ResultCode.SUCCESS,
            flext_ldap.c.Ldap.ResultCode.NO_SUCH_OBJECT,
            flext_ldap.c.Ldap.ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
        }:
            error = f"{result.get('result')} {result.get('description')}"
            return answer.model_copy(update={"self_read_error": error})
        return answer.model_copy(
            update={
                "self_readable": any(
                    item.get("type") == flext_ldap.c.Ldap.SEARCH_ENTRY_TYPE
                    for item in connection.response or []
                )
            }
        )

    @staticmethod
    def _refused(
        connection: ldap3.Connection,
        action: str,
    ) -> p.Result[Sequence[str]]:
        """Report a server refusal with its LDAP code and description.

        Returns:
            The failed ``p.Result[Sequence[str]]``.

        """
        result = connection.result or {}
        return r[Sequence[str]].fail(
            f"{action} ({result.get('result')} {result.get('description')})"
        )

    @staticmethod
    def _open(connection: ldap3.Connection, settings: p.Ldap.ConnectionConfig) -> None:
        """Open the socket and start TLS when the configuration asks for it."""
        if settings.use_tls:
            connection.open()
            _ = connection.start_tls(read_server_info=False)

    @staticmethod
    def _parse_answer(connection: ldap3.Connection, user: str) -> m.Ldap.BindAnswer:
        """Parse the bind result into a BindAnswer.

        Returns:
            The parsed ``m.Ldap.BindAnswer``.

        """
        return m.Ldap.BindAnswer.model_validate({
            **(connection.result or {}),
            "accepted": connection.bound,
            "dn": user,
        })

    @staticmethod
    def _timeout_result[TValue](
        connection: ldap3.Connection,
        settings: p.Ldap.ConnectionConfig,
        timeout_error: BaseException,
    ) -> p.Result[TValue]:
        """Release the connection and report the timeout as a typed failure.

        Returns:
            The failed ``p.Result[TValue]`` carrying the typed cause.

        """
        FlextLdapUtilitiesBind._release(connection, timeout_error)
        message = (
            f"LDAP exchange timed out after {settings.timeout}s: "
            f"{settings.host}:{settings.port}"
        )
        typed_timeout = e.FlextTimeoutError(
            message,
            timeout_seconds=settings.timeout,
            operation=flext_ldap.c.Ldap.OperationName.CONNECT,
        )
        typed_timeout.__cause__ = timeout_error
        return r[TValue].fail(
            message,
            error_code=flext_ldap.c.ErrorCode.TIMEOUT_ERROR,
            exception=typed_timeout,
        )

    @staticmethod
    def _disconnect_result[TValue](
        connection: ldap3.Connection,
        settings: p.Ldap.ConnectionConfig,
        connection_error: BaseException,
    ) -> p.Result[TValue]:
        """Release the connection and report the peer drop as a typed failure.

        Returns:
            The failed ``p.Result[TValue]`` carrying the typed cause.

        """
        FlextLdapUtilitiesBind._release(connection, connection_error)
        message = (
            f"Connection lost during the LDAP exchange: {settings.host}:{settings.port}"
        )
        typed_disconnect = e.FlextConnectionError(
            message,
            host=settings.host,
            port=settings.port,
        )
        typed_disconnect.__cause__ = connection_error
        return r[TValue].fail(
            message,
            error_code=flext_ldap.c.ErrorCode.CONNECTION_ERROR,
            exception=typed_disconnect,
        )

    @staticmethod
    def _release(connection: ldap3.Connection, failure: BaseException | None) -> None:
        """Unbind the connection; cleanup errors never replace answer."""
        try:
            _ = connection.unbind()
        except flext_ldap.c.Ldap.EXC_CONNECTION as cleanup_error:
            if failure is not None:
                failure.add_note(f"unbind failed: {cleanup_error}")


__all__: list[str] = ["FlextLdapUtilitiesBind"]
