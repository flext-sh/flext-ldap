"""LDAP account bind utility: one bind, answer as data.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import cast

import ldap3
from flext_ldif import e, r

import flext_ldap
from flext_ldap import _utilities, m, p
from flext_ldap._utilities import FlextLdapUtilitiesBase


class FlextLdapUtilitiesBind(FlextLdapUtilitiesBase):
    """Account bind that reports the server answer and reads nothing else."""

    @staticmethod
    def bind_account(
        settings: p.Ldap.ConnectionConfig,
        *,
        user: str,
        password: str,
    ) -> p.Result[p.Ldap.BindAnswer]:
        """Bind ``user`` once and return the server answer, refusal included.

        The server is never inspected: no schema, no rootDSE, no detection.
        ``settings.timeout`` bounds connect and every response wait. A refused
        bind is a normal answer; transport failures (peer drop, timeout, TLS)
        fail with a typed causal exception that preserves the native one.

        Returns:
            The ``p.Result[p.Ldap.BindAnswer]``.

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
            receive_timeout=settings.timeout,
        )
        try:
            FlextLdapUtilitiesBind._open(connection, settings)
            _ = connection.bind(read_server_info=False)
            answer = FlextLdapUtilitiesBind._parse_answer(connection, user)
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
        return r[p.Ldap.BindAnswer].ok(value=answer)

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
    def _timeout_result(
        connection: ldap3.Connection,
        settings: p.Ldap.ConnectionConfig,
        timeout_error: BaseException,
    ) -> p.Result[p.Ldap.BindAnswer]:
        """Release the connection and report the timeout as a typed failure.

        Returns:
            The failed ``p.Result[p.Ldap.BindAnswer]`` carrying the typed cause.

        """
        FlextLdapUtilitiesBind._release(connection, timeout_error)
        message = (
            f"Bind timed out after {settings.timeout}s: {settings.host}:{settings.port}"
        )
        typed_timeout = e.FlextTimeoutError(
            message,
            timeout_seconds=settings.timeout,
            operation=flext_ldap.c.Ldap.OperationName.CONNECT,
        )
        typed_timeout.__cause__ = timeout_error
        return r[p.Ldap.BindAnswer].fail(
            message,
            error_code=flext_ldap.c.ErrorCode.TIMEOUT_ERROR,
            exception=typed_timeout,
        )

    @staticmethod
    def _disconnect_result(
        connection: ldap3.Connection,
        settings: p.Ldap.ConnectionConfig,
        connection_error: BaseException,
    ) -> p.Result[p.Ldap.BindAnswer]:
        """Release the connection and report the peer drop as a typed failure.

        Returns:
            The failed ``p.Result[p.Ldap.BindAnswer]`` carrying the typed cause.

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
        return r[p.Ldap.BindAnswer].fail(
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
