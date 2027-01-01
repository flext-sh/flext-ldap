"""LDAP3 adapter — FlextLdapLdap3ConnectionManager.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldap import c, e, r
from flext_ldap.adapters._ldap3 import FlextLdapLdap3Wrappers

if TYPE_CHECKING:
    from flext_ldap import p


class FlextLdapLdap3ConnectionManager:
    """Connection management logic (SRP)."""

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
            if not FlextLdapLdap3Wrappers.start_tls(connection):
                return e.fail_operation("start TLS")
            return r[bool].ok(value=True)
        except c.EXC_BROAD_IO_TYPE as tls_error:
            error_msg = f"Failed to start TLS: {tls_error}"
            return r[bool].fail(error_msg)


__all__: list[str] = ["FlextLdapLdap3ConnectionManager"]
