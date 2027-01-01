"""Native ldap3 values that callers need by name: failures and escaped text.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from ldap3.core.exceptions import LDAPException, LDAPResponseTimeoutError
from ldap3.utils.conv import escape_filter_chars

from flext_ldap import c


class FlextLdapUtilitiesServerNative:
    """Expose what a caller reads of ldap3 without importing the library."""

    @staticmethod
    def connection_failures() -> tuple[type[Exception], ...]:
        """Name what a connect, bind or exchange raises when it fails.

        Returns:
            The broad I/O failures plus every native LDAP failure.

        """
        return (*c.EXC_BROAD_IO_TYPE, LDAPException)

    @staticmethod
    def timeout_failures() -> tuple[type[Exception], ...]:
        """Name what an unanswered exchange raises; test it before the others.

        Returns:
            The standard timeout and the native response timeout.

        """
        return (TimeoutError, LDAPResponseTimeoutError)

    @staticmethod
    def escape_filter_value(value: str) -> str:
        """Escape one value for an RFC 4515 filter.

        Returns:
            The escaped text.

        """
        return escape_filter_chars(value)


__all__: list[str] = ["FlextLdapUtilitiesServerNative"]
