"""LDAP account bind utility: one bind, answer as data.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Never, cast

import ldap3
from flext_ldif import e, r

from flext_ldap._utilities import (
    FlextLdapUtilitiesBase,
    FlextLdapUtilitiesServer,
    FlextLdapUtilitiesValidation,
)
from flext_ldap.constants import c
from flext_ldap.models import m
from flext_ldap.protocols import p


class FlextLdapUtilitiesBind(FlextLdapUtilitiesBase):
    """Account bind and anonymous lookup that report the server answer as data."""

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
        fail with a typed causal exception that preserves the native one. With
        ``read_self`` an accepted bind is followed, on the same connection, by
        a base-scope search of ``user``; the answer reports whether that entry
        was readable, or that a timeout or a cut left it unknown.

        Returns:
            The ``p.Result[p.Ldap.BindAnswer]``.

        """
        return FlextLdapUtilitiesBind._session(
            settings,
            user=user,
            password=password,
            operate_phase=c.Ldap.OperationName.BIND,
            operate=lambda connection: FlextLdapUtilitiesBind._parse_answer(
                connection,
                user,
                read_self=read_self,
            ),
        )

    @staticmethod
    def lookup_dn(
        settings: p.Ldap.ConnectionConfig,
        *,
        base_dn: str,
        uid: str,
    ) -> p.Result[p.Ldap.DnLookup]:
        """Resolve the DNs of ``uid`` below ``base_dn`` through an anonymous bind.

        A ``uid`` holding a backslash, ``*``, a parenthesis or NUL (see
        ``c.Ldap.FILTER_VALUE_FORBIDDEN_CHARS``) fails before any connection: ldap3
        never unescapes filter values, so such a uid can neither match nor be
        sent safely. Otherwise one anonymous bind, then one subtree search for
        the uid asking no attributes, capped at two answers. A refused
        anonymous bind and a search the server answers with an error are data.
        The server is never inspected: no schema, no rootDSE, no detection.
        Transport failures fail with a typed causal exception, as in
        ``bind_account``; a timeout during the search reports the search.

        Returns:
            The ``p.Result[p.Ldap.DnLookup]``.

        """
        return FlextLdapUtilitiesValidation.filter_value(uid).flat_map(
            lambda safe_uid: FlextLdapUtilitiesBind._session(
                settings,
                user=None,
                password=None,
                operate_phase=c.Ldap.OperationName.SEARCH,
                operate=lambda connection: FlextLdapUtilitiesBind._lookup(
                    connection,
                    base_dn=base_dn,
                    uid=safe_uid,
                ),
            ),
        )

    @staticmethod
    def _session[T](
        settings: p.Ldap.ConnectionConfig,
        *,
        user: str | None,
        password: str | None,
        operate_phase: c.Ldap.OperationName,
        operate: Callable[[ldap3.Connection], T],
    ) -> p.Result[T]:
        """Open, bind and run ``operate`` on one short-lived connection.

        A timeout while connecting or binding reports ``CONNECT``; one inside
        ``operate`` reports ``operate_phase``.

        Returns:
            ``operate``'s value, or the typed transport failure.

        """
        phase = c.Ldap.OperationName.CONNECT
        server = FlextLdapUtilitiesServer.create_connection_server(
            settings,
            get_info=c.Ldap.Ldap3GetInfo.NO_INFO,
        )
        connection = ldap3.Connection(
            cast(ldap3.Server, server),
            user=user,
            password=password,
            auto_bind=False,
            check_names=False,
            raise_exceptions=False,
            receive_timeout=settings.timeout,
        )
        try:
            FlextLdapUtilitiesBind._open(connection, settings)
            _ = connection.bind(read_server_info=False)
            phase = operate_phase
            value = operate(connection)
        except c.Ldap.EXC_TIMEOUT as timeout_error:
            return FlextLdapUtilitiesBind._timeout_result(
                connection,
                settings,
                timeout_error,
                phase,
            )
        except c.Ldap.EXC_CONNECTION as connection_error:
            return FlextLdapUtilitiesBind._disconnect_result(
                connection,
                settings,
                connection_error,
            )
        except BaseException as failure:
            FlextLdapUtilitiesBind._release(connection, failure)
            raise
        FlextLdapUtilitiesBind._release(connection, None)
        return r.ok(value)

    @staticmethod
    def _open(connection: ldap3.Connection, settings: p.Ldap.ConnectionConfig) -> None:
        """Open the socket and start TLS when the configuration asks for it."""
        if settings.use_tls:
            connection.open()
            _ = connection.start_tls(read_server_info=False)

    @staticmethod
    def _parse_answer(
        connection: ldap3.Connection,
        user: str,
        *,
        read_self: bool,
    ) -> m.Ldap.BindAnswer:
        """Parse the bind result into a BindAnswer, reading self when asked.

        Returns:
            The parsed ``m.Ldap.BindAnswer``.

        """
        accepted = connection.bound
        payload = {
            **(connection.result or {}),
            "accepted": accepted,
            "dn": user,
        }
        if read_self and accepted:
            payload["read_self"] = FlextLdapUtilitiesBind._read_self(connection, user)
        return m.Ldap.BindAnswer.model_validate(payload)

    @staticmethod
    def _read_self(connection: ldap3.Connection, user: str) -> c.Ldap.ReadSelfState:
        """Base-search ``user`` on the bind connection and classify the answer.

        Returns:
            ``READABLE`` when the server returned the entry, ``NOT_READABLE``
            when it answered without it, ``UNKNOWN_TIMEOUT`` or
            ``UNKNOWN_CUT`` when no answer arrived.

        """
        try:
            _ = connection.search(
                search_base=user,
                search_filter=c.Ldap.ALL_ENTRIES_FILTER,
                search_scope=c.Ldap.Ldap3SearchScope.BASE.value,
                attributes=[c.Ldap.AttributeName.NO_ATTRIBUTES.value],
                size_limit=1,
            )
        except c.Ldap.EXC_TIMEOUT:
            return c.Ldap.ReadSelfState.UNKNOWN_TIMEOUT
        except c.Ldap.EXC_CONNECTION:
            return c.Ldap.ReadSelfState.UNKNOWN_CUT
        if FlextLdapUtilitiesBind._entry_dns(connection):
            return c.Ldap.ReadSelfState.READABLE
        return c.Ldap.ReadSelfState.NOT_READABLE

    @staticmethod
    def _lookup(
        connection: ldap3.Connection,
        *,
        base_dn: str,
        uid: str,
    ) -> m.Ldap.DnLookup:
        """Search the validated uid after the anonymous bind and classify it.

        Returns:
            The ``m.Ldap.DnLookup`` for a refused bind, a failed search or the
            DNs found.

        """
        if not connection.bound:
            return FlextLdapUtilitiesBind._lookup_answer(
                connection,
                c.Ldap.DnLookupStatus.BIND_REFUSED,
            )
        _ = connection.search(
            search_base=base_dn,
            search_filter=c.Ldap.UID_FILTER_TEMPLATE.format(uid=uid),
            search_scope=c.Ldap.Ldap3SearchScope.SUBTREE.value,
            attributes=[c.Ldap.AttributeName.NO_ATTRIBUTES.value],
            size_limit=c.Ldap.DN_LOOKUP_SIZE_LIMIT,
        )
        code = (connection.result or {}).get("result")
        if code in {
            c.Ldap.ResultCode.SUCCESS,
            c.Ldap.ResultCode.SIZE_LIMIT_EXCEEDED,
        }:
            return FlextLdapUtilitiesBind._lookup_answer(
                connection,
                c.Ldap.DnLookupStatus.FOUND,
                dns=FlextLdapUtilitiesBind._entry_dns(connection),
            )
        return FlextLdapUtilitiesBind._lookup_answer(
            connection,
            c.Ldap.DnLookupStatus.SEARCH_FAILED,
        )

    @staticmethod
    def _lookup_answer(
        connection: ldap3.Connection,
        status: c.Ldap.DnLookupStatus,
        *,
        dns: tuple[str, ...] = (),
    ) -> m.Ldap.DnLookup:
        """Build the lookup answer from the last server response.

        Returns:
            The validated ``m.Ldap.DnLookup``.

        """
        result = connection.result or {}
        return m.Ldap.DnLookup.model_validate({
            "status": status,
            "dns": dns,
            "code": result.get("result"),
            "description": result.get("description"),
        })

    @staticmethod
    def _entry_dns(connection: ldap3.Connection) -> tuple[str, ...]:
        """Return the DNs of the search entries the server sent.

        Returns:
            The entry DNs in arrival order, referrals excluded.

        """
        return tuple(
            str(entry["dn"])
            for entry in connection.response or []
            if entry.get("type") == "searchResEntry"
        )

    @staticmethod
    def _timeout_result(
        connection: ldap3.Connection,
        settings: p.Ldap.ConnectionConfig,
        timeout_error: BaseException,
        operation: c.Ldap.OperationName,
    ) -> p.Result[Never]:
        """Release the connection and report the timeout as a typed failure.

        Returns:
            The failed ``p.Result[Never]`` carrying the typed cause.

        """
        FlextLdapUtilitiesBind._release(connection, timeout_error)
        label = (
            "Search" if operation is c.Ldap.OperationName.SEARCH else "Bind"
        )
        message = (
            f"{label} timed out after {settings.timeout}s: "
            f"{settings.host}:{settings.port}"
        )
        typed_timeout = e.FlextTimeoutError(
            message,
            timeout_seconds=settings.timeout,
            operation=operation,
        )
        typed_timeout.__cause__ = timeout_error
        return r.fail(
            message,
            error_code=c.ErrorCode.TIMEOUT_ERROR,
            exception=typed_timeout,
        )

    @staticmethod
    def _disconnect_result(
        connection: ldap3.Connection,
        settings: p.Ldap.ConnectionConfig,
        connection_error: BaseException,
    ) -> p.Result[Never]:
        """Release the connection and report the peer drop as a typed failure.

        Returns:
            The failed ``p.Result[Never]`` carrying the typed cause.

        """
        FlextLdapUtilitiesBind._release(connection, connection_error)
        message = (
            f"Connection lost before any LDAP response: {settings.host}:{settings.port}"
        )
        typed_disconnect = e.FlextConnectionError(
            message,
            host=settings.host,
            port=settings.port,
        )
        typed_disconnect.__cause__ = connection_error
        return r.fail(
            message,
            error_code=c.ErrorCode.CONNECTION_ERROR,
            exception=typed_disconnect,
        )

    @staticmethod
    def _release(connection: ldap3.Connection, failure: BaseException | None) -> None:
        """Unbind the connection; cleanup errors never replace answer."""
        try:
            _ = connection.unbind()
        except c.Ldap.EXC_CONNECTION as cleanup_error:
            if failure is not None:
                failure.add_note(f"unbind failed: {cleanup_error}")


__all__: list[str] = ["FlextLdapUtilitiesBind"]
