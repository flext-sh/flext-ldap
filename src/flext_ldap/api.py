"""Public API facade for flext-ldap.

The package root freezes this facade as the stable user entrypoint. Public
consumers import ``FlextLdap`` or ``ldap`` from ``flext_ldap`` and reach
domain concerns through canonical aliases and namespaces, not private adapter
modules.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_ldap.services import FlextLdapApiRuntime, FlextLdapConnection, FlextLdapSync


class FlextLdap(FlextLdapConnection, FlextLdapSync, FlextLdapApiRuntime):
    """Public LDAP facade composed through cooperative MRO."""


ldap: FlextLdap
"""The process-wide ldap facade singleton; resolved on first read."""


def __getattr__(name: str) -> FlextLdap:
    """Resolve the ldap singleton only when it is read.

    Returns:
        The validated process-wide singleton.

    Raises:
        AttributeError: For any other name.

    """
    if name == "ldap":
        return FlextLdap.fetch_global()
    raise AttributeError(name)


__all__: list[str] = ["FlextLdap", "ldap"]
