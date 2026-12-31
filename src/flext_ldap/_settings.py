"""Configuration management for LDAP operations.

This module defines configuration settings using Pydantic v2 models with validation.
Provides singleton pattern configuration classes for LDAP operations with environment
variable support and thread-safe instance management.

Modules: FlextLdapSettings
Scope: LDAP connection configuration, environment variable loading
Pattern: Singleton with dependency injection support, Pydantic v2 BaseSettings

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import Annotated, ClassVar, Literal

from flext_core import FlextSettingsConfig, m, t
from flext_ldif import FlextLdifSettings


class FlextLdapSettings(FlextLdifSettings):
    """LDAP runtime settings."""

    model_config: ClassVar[FlextSettingsConfig.SettingsConfigDict] = (
        FlextSettingsConfig.SettingsConfigDict(
            env_prefix="FLEXT_LDAP_",
            extra="ignore",
        )
    )

    class LdapSettings(m.BaseModel):
        """Namespaced LDAP runtime settings."""

        host: Annotated[str, m.Field(description="LDAP server host")] = "localhost"
        port: Annotated[
            int,
            m.Field(ge=1, le=65535, description="LDAP server port"),
        ] = 389
        use_ssl: Annotated[bool, m.Field(description="Enable LDAPS")] = False
        use_tls: Annotated[bool, m.Field(description="Enable STARTTLS")] = False
        tls_validate: Annotated[
            Literal["required", "none"],
            m.Field(
                description=(
                    "Peer certificate and hostname validation for LDAPS or "
                    "StartTLS; disabling it requires the explicit NONE mode"
                ),
            ),
        ] = "required"
        ca_certs_file: Annotated[
            t.FilePath | None,
            m.Field(
                description=(
                    "PEM CA bundle trusted for the server certificate; "
                    "the system trust store applies when unset"
                ),
            ),
        ] = None
        server_name: Annotated[
            t.NonEmptyStr | None,
            m.Field(
                description=(
                    "Expected certificate server name, sent as SNI and "
                    "accepted by the hostname check besides host"
                ),
            ),
        ] = None
        bind_dn: Annotated[str, m.Field(description="LDAP bind distinguished name")] = (
            ""
        )
        bind_password: Annotated[
            str, m.Field(description="LDAP bind password", repr=False)
        ] = ""
        timeout: Annotated[
            int,
            m.Field(ge=1, description="LDAP operation timeout in seconds"),
        ] = 30
        auto_bind: Annotated[
            bool,
            m.Field(description="Auto-bind connection after connect"),
        ] = True
        auto_range: Annotated[
            bool,
            m.Field(description="Enable LDAP range retrieval"),
        ] = True

    Ldap: LdapSettings = m.Field(
        default_factory=LdapSettings,
        description="Namespaced LDAP settings branch.",
    )


settings: FlextLdapSettings
"""The process-wide validated settings singleton; resolved on first read."""


def __getattr__(name: str) -> FlextLdapSettings:
    """Resolve the settings singleton only when it is read.

    Returns:
        The validated process-wide singleton.

    Raises:
        AttributeError: For any other name.

    """
    if name == "settings":
        return FlextLdapSettings.fetch_global()
    raise AttributeError(name)


__all__: list[str] = ["FlextLdapSettings", "settings"]
