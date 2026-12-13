# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Ldap. Constants package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_ldap._constants.base import FlextLdapConstantsBase


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {"FlextLdapConstantsBase": ".base"}
__all__ = ("FlextLdapConstantsBase",)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
