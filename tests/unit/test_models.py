"""Tests for models.

Copyright (c) 2026 FLEXT Team. All rights reserved.
tests/unit/test_models
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra
import pytest

import tests
from tests import c

pytestmark = pytest.mark.unit


class TestsFlextLdapModelsUnit:
    """Behavioral contract for FlextLdapModels public model surface."""

    @staticmethod
    def test_entry_exposes_dn_value_and_null_attributes() -> None:
        """Verify entry exposes dn value and null attributes."""
        dn = tests.m.Ldif.DN(value=c.Tests.RFC_DEFAULT_BASE_DN)
        entry = tests.m.Ldif.Entry(dn=dn, attributes=None, domain_events=[])

        tests.u.Tests.that(entry.dn_str, eq=c.Tests.RFC_DEFAULT_BASE_DN)
        tests.u.Tests.that(entry.attributes, none=True)

    @staticmethod
    def test_entry_exposes_attributes_through_public_accessor() -> None:
        """Verify entry exposes attributes through public accessor."""
        dn = tests.m.Ldif.DN(value=c.Tests.RFC_DEFAULT_BASE_DN)
        entry = tests.m.Ldif.Entry(
            dn=dn,
            attributes=tests.m.Ldif.Attributes(
                attributes={"cn": ["alice"], "sn": ["smith"]}
            ),
            domain_events=[],
        )

        tests.u.Tests.that(entry.attributes_dict, eq={"cn": ["alice"], "sn": ["smith"]})

    @staticmethod
    def test_connection_config_default_values() -> None:
        """Verify connection config default values."""
        settings = tests.m.Ldap.ConnectionConfig(port=c.Ldap.PORT)

        tests.u.Tests.that(settings.host, eq=c.LOCALHOST)
        tests.u.Tests.that(settings.port, eq=c.Ldap.PORT)
        tests.u.Tests.that(settings.use_ssl, eq=False)
        tests.u.Tests.that(settings.use_tls, eq=False)
        tests.u.Tests.that(settings.bind_dn, none=True)
        tests.u.Tests.that(settings.bind_password, none=True)
        tests.u.Tests.that(settings.timeout, eq=c.Ldap.TIMEOUT)
        tests.u.Tests.that(settings.auto_bind, eq=True)
        tests.u.Tests.that(settings.auto_range, eq=True)

    @staticmethod
    def test_connection_config_custom_values() -> None:
        """Verify connection config custom values."""
        settings = tests.m.Ldap.ConnectionConfig(
            host=c.Tests.MODELS_LDAP_EXAMPLE_HOST,
            port=c.Tests.CONFIG_LDAPS_PORT,
            use_ssl=True,
            bind_dn=c.Tests.ENTRY_DN_ADMIN_EXAMPLE,
            bind_password=c.Tests.BIND_ADMIN_PASSWORD,
            timeout=c.Tests.MODELS_CUSTOM_TIMEOUT,
        )

        tests.u.Tests.that(settings.host, eq=c.Tests.MODELS_LDAP_EXAMPLE_HOST)
        tests.u.Tests.that(settings.port, eq=c.Tests.CONFIG_LDAPS_PORT)
        tests.u.Tests.that(settings.use_ssl, eq=True)
        tests.u.Tests.that(settings.bind_dn, eq=c.Tests.ENTRY_DN_ADMIN_EXAMPLE)
        tests.u.Tests.that(settings.bind_password, eq=c.Tests.BIND_ADMIN_PASSWORD)
        tests.u.Tests.that(settings.timeout, eq=c.Tests.MODELS_CUSTOM_TIMEOUT)

    @staticmethod
    def test_connection_config_rejects_ssl_and_tls_together() -> None:
        """Verify connection config rejects ssl and tls together."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(
            c.ValidationError, match="mutually exclusive"
        ):
            tests.m.Ldap.ConnectionConfig(port=c.Ldap.PORT, use_ssl=True, use_tls=True)

    @staticmethod
    @pytest.mark.parametrize("case", c.Tests.ConnectionSecurityCase)
    def test_connection_config_accepts_single_security_mode(
        case: c.Tests.ConnectionSecurityCase,
    ) -> None:
        """Verify connection config accepts single security mode."""
        use_ssl, use_tls = c.Tests.MODELS_ALLOWED_SECURITY_COMBOS[case]

        settings = tests.m.Ldap.ConnectionConfig(
            port=c.Ldap.PORT,
            use_ssl=use_ssl,
            use_tls=use_tls,
        )

        tests.u.Tests.that(settings.use_ssl, eq=use_ssl)
        tests.u.Tests.that(settings.use_tls, eq=use_tls)

    @pytest.mark.parametrize(
        "port",
        [c.Tests.CONFIG_PORT_MIN, c.Tests.CONFIG_PORT_MAX],
    )
    @staticmethod
    def test_connection_config_accepts_boundary_ports(port: int) -> None:
        """Verify connection config accepts boundary ports."""
        settings = tests.m.Ldap.ConnectionConfig(port=port)

        tests.u.Tests.that(settings.port, eq=port)

    @staticmethod
    @pytest.mark.parametrize("invalid_port", c.Tests.MODELS_INVALID_PORTS)
    def test_connection_config_rejects_out_of_range_ports(
        invalid_port: int,
    ) -> None:
        """Verify connection config rejects out of range ports."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(c.ValidationError):
            tests.m.Ldap.ConnectionConfig(port=invalid_port)

    @staticmethod
    def test_connection_config_model_dump_exposes_public_fields() -> None:
        """Verify connection config model dump exposes public fields."""
        settings = tests.m.Ldap.ConnectionConfig(port=c.Ldap.PORT)

        dump = settings.model_dump()

        tests.u.Tests.that(dump, keys=[c.Tests.FIELD_HOST, c.Tests.FIELD_PORT])
        tests.u.Tests.that(dump[c.Tests.FIELD_HOST], eq=c.LOCALHOST)
        tests.u.Tests.that(dump[c.Tests.FIELD_PORT], eq=c.Ldap.PORT)

    @staticmethod
    def test_connection_config_survives_dump_validate_roundtrip() -> None:
        """Verify connection config survives dump validate roundtrip."""
        original = tests.m.Ldap.ConnectionConfig(
            host=c.Tests.MODELS_LDAP_EXAMPLE_HOST,
            port=c.Tests.CONFIG_LDAPS_PORT,
            use_ssl=True,
            timeout=c.Tests.MODELS_CUSTOM_TIMEOUT,
        )

        restored = tests.m.Ldap.ConnectionConfig.model_validate(original.model_dump())

        tests.u.Tests.that(restored, eq=original)
