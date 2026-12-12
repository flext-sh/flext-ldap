"""LDAP validation utility methods.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TypeIs

from flext_ldif import r

from flext_ldap._utilities import FlextLdapUtilitiesBase
from flext_ldap.constants import c
from flext_ldap.protocols import p
from flext_ldap.typings import t


class FlextLdapUtilitiesValidation(FlextLdapUtilitiesBase):
    """LDAP validation helpers."""

    @staticmethod
    def valid_status(value: str | t.JsonValue) -> TypeIs[str]:
        """Return whether a value is a valid LDAP status.

        Args:
            value: Candidate value to validate.

        Returns:
            True when the value is a known LDAP status string.

        """
        if isinstance(value, c.Ldap.Status):
            return True
        return value in c.Ldap.VALID_STATUSES

    @staticmethod
    def filter_value(value: str) -> p.Result[str]:
        """Accept a value only when it is safe to place in a search filter.

        ldap3 never unescapes filter assertion values, so an escaped value
        would reach the server as literal bytes and never match, and a raw one
        with ``*``, parentheses or a backslash changes the filter itself.

        Args:
            value: Candidate filter assertion value.

        Returns:
            The unchanged value, or a failure naming the forbidden characters.

        """
        forbidden = sorted(
            char for char in set(value) if char in c.Ldap.FILTER_VALUE_FORBIDDEN_CHARS
        )
        if forbidden:
            return r[str].fail(
                f"Filter value holds characters that cannot be matched: {forbidden!r}",
            )
        return r[str].ok(value)


__all__: list[str] = ["FlextLdapUtilitiesValidation"]
