# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldap. Utilities package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldap._utilities.base import FlextLdapUtilitiesBase
    from flext_ldap._utilities.bind import FlextLdapUtilitiesBind
    from flext_ldap._utilities.comparison import FlextLdapUtilitiesComparison
    from flext_ldap._utilities.conversion import FlextLdapUtilitiesConversion
    from flext_ldap._utilities.detection import FlextLdapUtilitiesDetection
    from flext_ldap._utilities.normalization import FlextLdapUtilitiesNormalization
    from flext_ldap._utilities.root_dse import FlextLdapUtilitiesRootDse
    from flext_ldap._utilities.server import FlextLdapUtilitiesServer
    from flext_ldap._utilities.validation import FlextLdapUtilitiesValidation


__all__: tuple[str, ...] = (
    "FlextLdapUtilitiesBase",
    "FlextLdapUtilitiesBind",
    "FlextLdapUtilitiesComparison",
    "FlextLdapUtilitiesConversion",
    "FlextLdapUtilitiesDetection",
    "FlextLdapUtilitiesNormalization",
    "FlextLdapUtilitiesRootDse",
    "FlextLdapUtilitiesServer",
    "FlextLdapUtilitiesValidation",
)

install_lazy_exports(
    __name__,
    globals(),
    {
        "FlextLdapUtilitiesBase": ".base",
        "FlextLdapUtilitiesBind": ".bind",
        "FlextLdapUtilitiesComparison": ".comparison",
        "FlextLdapUtilitiesConversion": ".conversion",
        "FlextLdapUtilitiesDetection": ".detection",
        "FlextLdapUtilitiesNormalization": ".normalization",
        "FlextLdapUtilitiesRootDse": ".root_dse",
        "FlextLdapUtilitiesServer": ".server",
        "FlextLdapUtilitiesValidation": ".validation",
    },
    public_exports=__all__,
    deferred_members=(
        "FlextLdapUtilitiesBind",
        "FlextLdapUtilitiesComparison",
        "FlextLdapUtilitiesConversion",
        "FlextLdapUtilitiesDetection",
        "FlextLdapUtilitiesNormalization",
        "FlextLdapUtilitiesRootDse",
        "FlextLdapUtilitiesServer",
        "FlextLdapUtilitiesValidation",
    ),
)
