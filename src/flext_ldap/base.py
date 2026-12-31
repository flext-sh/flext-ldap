"""Base service patterns for flext-ldap services.

Defines the canonical LDAP service root used by service mixins and the API facade:
- FlextLdapService provides typed settings access via settings
- All services MUST inherit from this base through cooperative MRO

Settings access goes through ``settings`` from the service runtime.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence

from flext_core import FlextService
from flext_ldif import FlextLdif

import flext_ldap
from flext_ldap import m, p, t


class FlextLdapService[
    TResult: t.JsonPayload | Sequence[t.JsonPayload] | p.BaseModel = t.JsonPayload
    | Sequence[t.JsonPayload],
](FlextService[TResult]):
    """Base class for all flext-ldap services.

    Services accept validated payloads or structural model results.
    """

    _ldif: p.Ldif.LdifClient = m.PrivateAttr(default_factory=FlextLdif)
    _server_type: str = m.PrivateAttr(
        default_factory=lambda: flext_ldap.c.Ldap.DEFAULT_TYPE
    )

    @classmethod
    def runtime_bootstrap_options(cls) -> p.RuntimeBootstrapOptions:
        """Return runtime bootstrap options for LDAP services."""
        return m.RuntimeBootstrapOptions(settings_type=flext_ldap.FlextLdapSettings)


s = FlextLdapService

__all__: list[str] = ["FlextLdapService", "s"]
