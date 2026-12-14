"""LDAP3 adapter — FlextLdapLdap3ConnectionManager.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import e, r
from ldap3 import ASYNC, Connection, Server, set_config_parameter

import flext_ldap
from flext_ldap.adapters import _ldap3

if TYPE_CHECKING:
    from flext_ldap import p


class FlextLdapLdap3ConnectionManager:
    """Connection management logic (SRP)."""

    @staticmethod
    def create_connection(
        server: p.Ldif.Ldap3Server,
        settings: p.Ldap.ConnectionConfig,
    ) -> p.Ldap.Ldap3Connection:
        """Create ldap3 p.Ldap.Ldap3Connection t.JsonValue.

        Business Rules:
            - Bind credentials (user, password) from settings
            - Constructor never binds; the adapter binds after taking ownership
            - auto_range from settings controls automatic range handling
            - The native ASYNC strategy lets independent requests share the
              one connection without paying one round trip each
            - Every response wait (bind, StartTLS, schema, operations) uses
              settings.timeout through ldap3's process-wide
              RESPONSE_WAITING_TIMEOUT; a socket receive timeout is not set
              because it makes the ASYNC receiver thread spin after close
            - p.Ldap.Ldap3Connection is created but may not be bound yet

        Architecture:
            - Uses ldap3 p.Ldap.Ldap3Connection() constructor directly
            - Returns p.Ldap.Ldap3Connection instance (may need bind() call)
            - No network calls during construction

        Args:
            server: ldap3 Server t.JsonValue from create_server().
            settings: p.Ldap.Ldap3Connection configuration with bind credentials.

        Returns:
            ldap3 p.Ldap.Ldap3Connection t.JsonValue, initially unbound.

        Raises:
            TypeError: If Expected ldap3.Server, got.

        """
        if not isinstance(server, Server):
            msg = f"Expected ldap3.Server, got {type(server).__name__}"
            raise TypeError(msg)
        # Preserve complete attribute descriptions, including language options.
        set_config_parameter("CASE_INSENSITIVE_ATTRIBUTE_NAMES", value=False)
        set_config_parameter("RESPONSE_WAITING_TIMEOUT", settings.timeout)
        return Connection(
            server=server,
            user=settings.bind_dn,
            password=settings.bind_password,
            auto_bind=False,
            auto_range=settings.auto_range,
            check_names=False,
            client_strategy=ASYNC,
        )

    @staticmethod
    def create_server(settings: p.Ldap.ConnectionConfig) -> p.Ldif.Ldap3Server:
        """Create the ldap3 Server for ``settings``.

        Business Rules:
            - LDAPS (use_ssl) and StartTLS (use_tls) always carry an explicit
              TLS policy built from tls_validate, ca_certs_file and server_name
            - Certificate and hostname validation are required by default;
              only the explicit tls_validate=NONE mode disables them
            - Connect timeout uses settings.timeout value
            - No network call happens during construction

        Args:
            settings: Connection configuration with host, port and TLS options.

        Returns:
            ldap3 Server configured for connection.

        """
        return flext_ldap.u.Ldap.create_connection_server(settings)

    @staticmethod
    def handle_tls(
        connection: p.Ldap.Ldap3Connection,
        settings: p.Ldap.ConnectionConfig,
    ) -> p.Result[bool]:
        """Handle STARTTLS if requested.

        Business Rules:
            - STARTTLS is only used if use_tls=True and use_ssl=False
            - SSL connections (use_ssl=True) skip STARTTLS
            - Calls connection.start_tls() for protocol-level TLS negotiation
            - Returns success if STARTTLS not needed or succeeds
            - Returns failure if STARTTLS fails

        Audit Implications:
            - STARTTLS failures are logged with error details
            - TLS negotiation is critical for security compliance

        Architecture:
            - Uses ldap3 Connection.start_tls() for protocol-level operation
            - Returns r pattern - no exceptions raised
            - LDAPException is caught and converted to failure

        Args:
            connection: Active ldap3.Connection instance.
            settings: Connection configuration with TLS settings.

        Returns:
            r[bool]: Success if STARTTLS not needed or succeeds.

        """
        if not settings.use_tls or settings.use_ssl:
            return r[bool].ok(value=True)
        try:
            if not _ldap3.FlextLdapLdap3Wrappers.start_tls(connection):
                return e.fail_operation("start TLS")
            return r[bool].ok(value=True)
        except flext_ldap.c.EXC_BROAD_IO_TYPE as tls_error:
            error_msg = f"Failed to start TLS: {tls_error}"
            return r[bool].fail(error_msg)


__all__: list[str] = ["FlextLdapLdap3ConnectionManager"]
