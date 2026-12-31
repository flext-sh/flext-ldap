"""Behavioral unit tests for the LDAPS/StartTLS certificate validation policy.

The connection configuration owns ``tls_validate``, ``ca_certs_file`` and
``server_name``; the server builder derives the ldap3 TLS policy from them.
The LDAP settings carry the same options and the connection configuration
built from them stays their single validator.
Everything here is construction only: no network call happens.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from pathlib import Path

import flext_infra
import pytest

import tests

pytestmark = [pytest.mark.unit]


class TestsFlextLdapTlsValidation:
    """TLS policy derivation, asserted through the public facades only."""

    @pytest.fixture
    @staticmethod
    def ca_file(tmp_path: Path) -> Path:
        """Provide a CA bundle path owned by the test.

        Returns:
            The resulting ``Path``.

        """
        path = tmp_path / tests.c.Tests.TLS_CA_FILENAME
        path.write_text(tests.c.Tests.TLS_CA_FILENAME, encoding="utf-8")
        return path

    @staticmethod
    @pytest.mark.parametrize(
        ("use_ssl", "use_tls"),
        [(True, False), (False, True)],
    )
    def test_tls_requires_certificate_validation_by_default(
        *,
        use_ssl: bool,
        use_tls: bool,
    ) -> None:
        """LDAPS and StartTLS verify the peer certificate unless told otherwise."""
        config = tests.m.Ldap.ConnectionConfig(use_ssl=use_ssl, use_tls=use_tls)

        server = tests.u.Ldap.create_connection_server(config)

        tls = tests.u.Tests.not_none(server.tls)
        tests.u.Tests.that(
            tls.validate,
            eq=tests.c.Ldap.TLS_VERIFY_MODE_BY_VALIDATION[
                tests.c.Ldap.DEFAULT_TLS_VALIDATION
            ],
        )
        tests.u.Tests.that(tls.ca_certs_file, none=True)
        tests.u.Tests.that(tls.sni, none=True)
        tests.u.Tests.that(tls.valid_names, none=True)

    @staticmethod
    def test_tls_policy_carries_ca_bundle_and_server_name(ca_file: Path) -> None:
        """The CA bundle and server name reach the TLS policy, SNI and name check."""
        config = tests.m.Ldap.ConnectionConfig(
            use_ssl=True,
            ca_certs_file=ca_file,
            server_name=tests.c.Tests.TLS_SERVER_NAME,
        )

        tls = tests.u.Tests.not_none(tests.u.Ldap.create_connection_server(config).tls)

        tests.u.Tests.that(tls.ca_certs_file, eq=str(ca_file))
        tests.u.Tests.that(tls.sni, eq=tests.c.Tests.TLS_SERVER_NAME)
        tests.u.Tests.that(tls.valid_names, eq=[tests.c.Tests.TLS_SERVER_NAME])

    @staticmethod
    def test_disabled_validation_is_explicit() -> None:
        """Only the explicit NONE mode turns certificate verification off."""
        config = tests.m.Ldap.ConnectionConfig(
            use_ssl=True,
            tls_validate=tests.c.Ldap.TlsValidation.NONE,
        )

        tls = tests.u.Tests.not_none(tests.u.Ldap.create_connection_server(config).tls)

        tests.u.Tests.that(
            tls.validate,
            eq=tests.c.Ldap.TLS_VERIFY_MODE_BY_VALIDATION[
                tests.c.Ldap.TlsValidation.NONE
            ],
        )

    @staticmethod
    def test_cleartext_connection_carries_no_tls_policy() -> None:
        """A plain LDAP connection builds no TLS policy."""
        server = tests.u.Ldap.create_connection_server(tests.m.Ldap.ConnectionConfig())

        tests.u.Tests.that(server.tls, none=True)

    @staticmethod
    def test_tls_options_without_tls_are_rejected() -> None:
        """TLS options that cannot take effect fail validation."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(
            tests.c.ValidationError,
            match=tests.c.Tests.TLS_OPTIONS_REQUIRE_TLS_ERROR,
        ):
            tests.m.Ldap.ConnectionConfig(server_name=tests.c.Tests.TLS_SERVER_NAME)

    @staticmethod
    def test_ca_bundle_with_disabled_validation_is_rejected(ca_file: Path) -> None:
        """A CA bundle contradicts disabled validation and fails validation."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(
            tests.c.ValidationError,
            match=tests.c.Tests.TLS_CA_CONTRADICTS_NONE_ERROR,
        ):
            tests.m.Ldap.ConnectionConfig(
                use_ssl=True,
                tls_validate=tests.c.Ldap.TlsValidation.NONE,
                ca_certs_file=ca_file,
            )

    @staticmethod
    def test_missing_ca_bundle_is_rejected(tmp_path: Path) -> None:
        """A CA bundle path that is not a file fails validation."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(tests.c.ValidationError):
            tests.m.Ldap.ConnectionConfig(
                use_ssl=True,
                ca_certs_file=tmp_path / tests.c.Tests.TLS_CA_FILENAME,
            )

    @staticmethod
    def test_settings_tls_vocabulary_matches_validation_modes() -> None:
        """The settings TLS vocabulary and default mirror the validation modes."""
        ldap_settings = tests.TestsFlextLdapSettings.LdapSettings
        schema = ldap_settings.model_json_schema()["properties"]["tls_validate"]

        tests.u.Tests.that(
            list(schema["enum"]),
            eq=[mode.value for mode in tests.c.Ldap.TlsValidation],
        )
        tests.u.Tests.that(
            ldap_settings().tls_validate,
            eq=tests.c.Ldap.DEFAULT_TLS_VALIDATION.value,
        )

    @staticmethod
    def test_settings_tls_options_reach_connection_config(ca_file: Path) -> None:
        """Settings TLS options survive the build of the connection config."""
        cfg = tests.TestsFlextLdapSettings(
            Ldap=tests.TestsFlextLdapSettings.LdapSettings(
                use_ssl=True,
                ca_certs_file=ca_file,
                server_name=tests.c.Tests.TLS_SERVER_NAME,
            ),
        )

        config = tests.m.Ldap.ConnectionConfig.model_validate(cfg.Ldap.model_dump())

        tests.u.Tests.that(config.tls_validate, eq=tests.c.Ldap.DEFAULT_TLS_VALIDATION)
        tests.u.Tests.that(config.ca_certs_file, eq=ca_file)
        tests.u.Tests.that(config.server_name, eq=tests.c.Tests.TLS_SERVER_NAME)

    @staticmethod
    def test_settings_disabled_validation_reaches_connection_config() -> None:
        """An explicit NONE mode in settings reaches the connection config."""
        cfg = tests.TestsFlextLdapSettings(
            Ldap=tests.TestsFlextLdapSettings.LdapSettings(
                use_tls=True,
                tls_validate=tests.c.Ldap.TlsValidation.NONE.value,
                server_name=tests.c.Tests.TLS_SERVER_NAME,
            ),
        )

        config = tests.m.Ldap.ConnectionConfig.model_validate(cfg.Ldap.model_dump())

        tests.u.Tests.that(config.tls_validate, eq=tests.c.Ldap.TlsValidation.NONE)
        tests.u.Tests.that(config.ca_certs_file, none=True)
        tests.u.Tests.that(config.server_name, eq=tests.c.Tests.TLS_SERVER_NAME)

    @staticmethod
    def test_settings_tls_options_without_tls_are_rejected() -> None:
        """Connection config rejects settings TLS options without LDAPS/StartTLS."""
        cfg = tests.TestsFlextLdapSettings(
            Ldap=tests.TestsFlextLdapSettings.LdapSettings(
                server_name=tests.c.Tests.TLS_SERVER_NAME,
            ),
        )

        with flext_infra.FlextInfraTestRunner.nodes.raises(
            tests.c.ValidationError,
            match=tests.c.Tests.TLS_OPTIONS_REQUIRE_TLS_ERROR,
        ):
            tests.m.Ldap.ConnectionConfig.model_validate(cfg.Ldap.model_dump())
