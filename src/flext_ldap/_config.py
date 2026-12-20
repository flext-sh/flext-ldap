"""FlextLdapConfig — frozen config singleton for flext-ldap (ADR-005 §7).

Model-less: business rules live in ``config/*.yaml`` under the ``Ldap:`` key and
are exposed through the open ``config.Ldap`` namespace (``extra="allow"``), with
no per-domain model. Access is ``config.Ldap.<domain>[<key>...]``.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import Annotated

from flext_core import FlextConfig
from pydantic import Field

from flext_ldap import FlextLdapModelsConfigNamespace


class FlextLdapConfig(FlextConfig):
    """Ldap config auto-loaded model-less from ``config/*.yaml``."""

    Ldap: Annotated[
        FlextLdapModelsConfigNamespace.ConfigNamespace,
        Field(
            description="Open namespace exposing ``config/*.yaml`` under ``Ldap``.",
        ),
    ] = FlextLdapModelsConfigNamespace.ConfigNamespace()


config: FlextLdapConfig
"""The process-wide frozen config singleton; resolved on first read."""


def __getattr__(name: str) -> FlextLdapConfig:
    """Resolve the config singleton only when it is read.

    Returns:
        The validated process-wide singleton.

    Raises:
        AttributeError: For any other name.

    """
    if name == "config":
        return FlextLdapConfig.fetch_global()
    raise AttributeError(name)


__all__: list[str] = ["FlextLdapConfig", "config"]
