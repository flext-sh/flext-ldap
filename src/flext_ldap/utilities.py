# AUTO-GENERATED FILE — Regenerate with: make check
"""FLEXT LDAP utility facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_ldif import FlextLdifUtilities

from flext_ldap._utilities import (
    FlextLdapUtilitiesBind,
    FlextLdapUtilitiesComparison,
    FlextLdapUtilitiesConversion,
    FlextLdapUtilitiesRootDse,
    FlextLdapUtilitiesServer,
    FlextLdapUtilitiesValidation,
)


class FlextLdapUtilities(FlextLdifUtilities):
    """LDAP-specific utility facade."""

    class Ldap(
        FlextLdapUtilitiesComparison,
        FlextLdapUtilitiesConversion,
        FlextLdapUtilitiesRootDse,
        FlextLdapUtilitiesServer,
        FlextLdapUtilitiesValidation,
        FlextLdapUtilitiesBind,
    ):
        """LDAP-specific utility namespace."""


u = FlextLdapUtilities
__all__: list[str] = ["FlextLdapUtilities", "u"]
