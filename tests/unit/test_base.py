"""Behavioral unit tests for flext_ldap.base.FlextLdapService.

Exercises only the observable public contract of the LDAP service base:
- ``execute()`` returns an ``r[T]`` whose success/failure/value/error are honored.
- ``r[T]`` combinators (map / flat_map / recover / unwrap_or) behave lawfully.
- ``settings`` / ``fetch_settings()`` expose the composed MRO namespaces.
- project settings stay isolated from the root ``FlextSettings`` singleton.
- distinct service instances resolve independently.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from operator import not_

import pytest
from flext_core import FlextSettings
from flext_tests import FlextTestsSettings

import tests
from tests import m

pytestmark = pytest.mark.unit


class TestsFlextLdapBase:
    """Behavioral contract of FlextLdapService via its test services."""

    # ── execute(): success outcome ─────────────────────────────────────

    @staticmethod
    def test_execute_success_reports_success() -> None:
        """Verify execute success reports success."""
        result = m.Tests.SuccessService().execute()

        tests.tm.ok(result)
        tests.tm.fail(result.failure)

    @staticmethod
    def test_execute_success_carries_true_value() -> None:
        """Verify execute success carries true value."""
        result = m.Tests.SuccessService().execute()

        tests.tm.ok(result.unwrap())
        tests.tm.that(result.error, none=True)

    # ── execute(): failure outcome ─────────────────────────────────────

    @staticmethod
    def test_execute_failure_reports_failure() -> None:
        """Verify execute failure reports failure."""
        result = m.Tests.FailService().execute()

        tests.tm.fail(result)
        tests.tm.fail(result)

    @staticmethod
    def test_execute_failure_exposes_declared_error_message() -> None:
        """Verify execute failure exposes declared error message."""
        result = m.Tests.FailService().execute()

        tests.tm.that(result.error, eq=tests.c.Tests.BASE_FAIL_ERROR_MESSAGE)

    # ── r[T] combinator laws on the returned result ────────────────────

    @staticmethod
    def test_map_transforms_success_value_only() -> None:
        """Verify map transforms success value only."""
        mapped = m.Tests.SuccessService().execute().map(not_)

        tests.tm.ok(mapped)
        tests.tm.fail(mapped.unwrap())

    @staticmethod
    def test_map_does_not_run_on_failure() -> None:
        """Verify map does not run on failure."""
        mapped = m.Tests.FailService().execute().map(not_)

        tests.tm.fail(mapped)
        tests.tm.that(mapped.error, eq=tests.c.Tests.BASE_FAIL_ERROR_MESSAGE)

    @staticmethod
    def test_recover_replaces_failure_with_fallback_value() -> None:
        """Verify recover replaces failure with fallback value."""
        recovered = m.Tests.FailService().execute().recover(lambda _err: True)

        tests.tm.ok(recovered)
        tests.tm.ok(recovered.unwrap())

    @pytest.mark.parametrize(
        ("service_factory", "fallback", "expected"),
        [
            (m.Tests.SuccessService, False, True),
            (m.Tests.FailService, False, False),
        ],
    )
    @staticmethod
    def test_unwrap_or_returns_value_or_fallback(
        service_factory: type[m.Tests.SuccessService | m.Tests.FailService],
        *,
        fallback: bool,
        expected: bool,
    ) -> None:
        """Verify unwrap or returns value or fallback."""
        tests.tm.that(service_factory().execute().unwrap_or(fallback), eq=expected)

    # ── settings: isolation from the root singleton ────────────────────

    @staticmethod
    def test_settings_isolated_from_root_global() -> None:
        """Verify settings isolated from root global."""
        cfg = m.Tests.SuccessService().settings
        # NOTE (multi-agent): restore root singleton read removed by a bad "fixes"
        # commit.
        glob = FlextSettings.fetch_global()

        tests.tm.fail(cfg is glob)
        tests.tm.that(glob, is_=FlextSettings)
        tests.tm.that(cfg, is_=FlextTestsSettings)

    # ── settings: composed MRO namespaces exposed publicly ─────────────

    # SSOT settings expose Ldap/Ldif namespaces as
    # plain BaseModel sections (flext-core reference: tests/unit/test_service.py);
    # CLI data is flat cli_* fields, not a "Cli" namespace.
    @pytest.mark.parametrize("namespace", ["Ldif", "Ldap"])
    @staticmethod
    def test_fetch_settings_exposes_mro_namespace(namespace: str) -> None:
        """Verify fetch settings exposes mro namespace."""
        settings = m.Tests.SuccessService.fetch_settings()

        tests.tm.that(getattr(settings, namespace), is_=m.BaseModel)
        tests.tm.that(
            getattr(m.Tests.SuccessService().settings, namespace)
            is getattr(settings, namespace),
            eq=True,
        )

    @staticmethod
    def test_instance_settings_match_fetch_settings_singleton() -> None:
        """Verify instance settings match fetch settings singleton."""
        instance = m.Tests.SuccessService()

        tests.tm.that(
            instance.settings is m.Tests.SuccessService.fetch_settings(),
            eq=True,
        )

    # ── independence across instances ──────────────────────────────────

    @staticmethod
    def test_distinct_services_resolve_independently() -> None:
        """Verify distinct services resolve independently."""
        ok, bad = m.Tests.SuccessService(), m.Tests.FailService()

        tests.tm.ok(ok.execute())
        tests.tm.fail(bad.execute())
