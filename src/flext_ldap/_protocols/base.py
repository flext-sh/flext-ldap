# AUTO-GENERATED FILE — Regenerate with: make check
"""Source-derived structural model contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
src/flext_ldap/_protocols/base
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from flext_ldif import FlextLdifProtocols


class FlextLdapProtocolsBase:
    """Own the structural contracts declared by its model source."""

    @runtime_checkable
    class ConfigNamespace(FlextLdifProtocols.BaseModel, Protocol):
        """Structural data contract projected from the owning model."""


__all__: list[str] = [
    "FlextLdapProtocolsBase",
]
