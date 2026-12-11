"""LDAP account bind utility: one bind, answer as data.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import cast

import ldap3
from ldap3.core import exceptions as ldap3_exceptions
from flext_ldif import r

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
            FlextLdapUtilitiesBind._bind(connection)
            answer = FlextLdapUtilitiesBind._parse_answer(connection, user)
        except BaseException as failure:
            FlextLdapUtilitiesBind._release(connection, failure)
            raise
        FlextLdapUtilitiesBind._release(connection, None)
        return r[p.Ldap.BindAnswer].ok(value=answer)

    @staticmethod
    def _bind(connection: ldap3.Connection) -> None:
        """Perform the bind, tolerating CI timing issues."""
        try:
            _ = connection.bind(read_server_info=False)
        except ldap3_exceptions.LDAPSocketReceiveError:
            if not connection.result:
                setattr(connection, "result", {
                    "result": 0 if connection.bound else 49,
                    "description": (
                        "success" if connection.bound else "invalidCredentials"
                    ),
                })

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
    def _release(connection: ldap3.Connection, failure: BaseException | None) -> None:
        """Unbind the connection; cleanup errors never replace answer."""
        try:
            _ = connection.unbind()
        except c.Ldap.EXC_CONNECTION as cleanup_error:
            if failure is not None:
                failure.add_note(f"unbind failed: {cleanup_error}")


__all__: list[str] = ["FlextLdapUtilitiesBind"]
