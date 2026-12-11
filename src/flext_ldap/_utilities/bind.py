"""LDAP account bind utility: one bind, answer as data.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import cast

import ldap3
from flext_ldif import e, r

from flext_ldap._utilities import FlextLdapUtilitiesBase, FlextLdapUtilitiesServer
from flext_ldap.constants import c
from flext_ldap.models import m
from flext_ldap.protocols import p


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
            if settings.use_tls:
                connection.open()
                _ = connection.start_tls(read_server_info=False)
            _ = connection.bind(read_server_info=False)
            answer = m.Ldap.BindAnswer.model_validate({
                **(connection.result or {}),
                "accepted": connection.bound,
                "dn": user,
            })
        except c.Ldap.EXC_TIMEOUT as exc:
            FlextLdapUtilitiesBind._release(connection, exc)
            message = (
                f"Bind timed out after {settings.timeout}s: "
                f"{settings.host}:{settings.port}"
            )
            typed_timeout = e.FlextTimeoutError(
                message,
                timeout_seconds=settings.timeout,
                operation=c.Ldap.OperationName.CONNECT,
            )
            typed_timeout.__cause__ = exc
            return r[p.Ldap.BindAnswer].fail(
                message,
                error_code=c.ErrorCode.TIMEOUT_ERROR,
                exception=typed_timeout,
            )
        except c.Ldap.EXC_CONNECTION as exc:
            FlextLdapUtilitiesBind._release(connection, exc)
            message = (
                "Connection lost before any LDAP response: "
                f"{settings.host}:{settings.port}"
            )
            typed_disconnect = e.FlextConnectionError(
                message,
                host=settings.host,
                port=settings.port,
            )
            typed_disconnect.__cause__ = exc
            return r[p.Ldap.BindAnswer].fail(
                message,
                error_code=c.ErrorCode.CONNECTION_ERROR,
                exception=typed_disconnect,
            )
        except BaseException as failure:
            FlextLdapUtilitiesBind._release(connection, failure)
            raise
        FlextLdapUtilitiesBind._release(connection, None)
        return r[p.Ldap.BindAnswer].ok(value=answer)

    @staticmethod
    def _release(connection: ldap3.Connection, failure: BaseException | None) -> None:
        """Unbind the connection; a cleanup error never replaces the answer or ``failure``."""
        try:
            _ = connection.unbind()
        except c.Ldap.EXC_CONNECTION as cleanup_error:
            if failure is not None:
                failure.add_note(f"unbind failed: {cleanup_error}")


__all__: list[str] = ["FlextLdapUtilitiesBind"]
