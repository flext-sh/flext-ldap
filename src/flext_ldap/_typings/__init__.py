# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldap. Typings package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldap._typings.ldap import FlextLdapTypesLdap


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {"FlextLdapTypesLdap": ".ldap"}
__all__ = ("FlextLdapTypesLdap",)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
