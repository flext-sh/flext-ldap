"""Behavioral unit tests for the LDAP connection lifecycle facade.

Exercises the public contract of ``flext_ldap.ldap`` (connect / disconnect /
execute / is_connected / context manager) through observable return values,
``r[T]`` outcomes, and public state only. No private attributes, collaborator
spying, or internal patching.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

import tests

if TYPE_CHECKING:
    from tests import p


pytestmark = [pytest.mark.unit]


class TestsFlextLdapConnection:
    """Connection lifecycle contract, asserted through the public API only."""

    @pytest.fixture
    @staticmethod
    def _isolated_disconnected_facade() -> Iterator[None]:
        """Guarantee each test starts and ends from a disconnected facade."""
        tests.ldap.disconnect()
        yield
        tests.ldap.disconnect()

    @staticmethod
    def _invalid_config() -> p.Ldap.ConnectionConfig:
        """Build a typed config pointing at an unreachable host.

        Returns:
            The resulting ``m.Ldap.ConnectionConfig``.

        """
        return tests.m.Ldap.ConnectionConfig(
            host=tests.c.Tests.CONFIG_INVALID_HOST,
            port=tests.c.Ldap.PORT,
            bind_dn=tests.c.Tests.BIND_ADMIN_DN,
            bind_password=tests.c.Tests.BIND_ADMIN_PASSWORD,
        )

    @staticmethod
    def test_is_connected_is_false_before_any_connection() -> None:
        """A freshly obtained facade reports no active connection."""
        tests.u.Tests.that(tests.ldap.is_connected, eq=False)

    @staticmethod
    def test_execute_without_connection_fails_with_not_connected() -> None:
        """execute() surfaces a NOT_CONNECTED failure when unbound."""
        error = tests.u.Tests.fail(tests.ldap.execute())

        tests.u.Tests.that(
            error.lower(),
            contains=str(tests.c.Ldap.ErrorMessage.NOT_CONNECTED).lower(),
        )

    @pytest.mark.parametrize("auto_retry", [False, True])
    def test_connect_invalid_host_fails_and_stays_disconnected(
        self,
        *,
        auto_retry: bool,
    ) -> None:
        """connect() to an unreachable host fails without binding the facade.

        The failure path is identical whether or not automatic retry is
        requested: the returned ``r[bool]`` is a failure and ``is_connected``
        remains ``False`` (no partial-success invention).
        """
        result = tests.ldap.connect(
            self._invalid_config(),
            auto_retry=auto_retry,
            max_retries=1,
            retry_delay=0.0,
        )

        error = tests.u.Tests.fail(result)
        tests.u.Tests.that(error, none=False)
        tests.u.Tests.that(tests.ldap.is_connected, eq=False)

    @staticmethod
    def test_disconnect_is_idempotent_and_preserves_failure_semantics() -> None:
        """Repeated disconnect() calls are safe and keep execute() failing."""
        tests.ldap.disconnect()
        tests.ldap.disconnect()

        tests.u.Tests.that(tests.ldap.is_connected, eq=False)
        error = tests.u.Tests.fail(tests.ldap.execute())
        tests.u.Tests.that(
            error.lower(),
            contains=str(tests.c.Ldap.ErrorMessage.NOT_CONNECTED).lower(),
        )

    @staticmethod
    def test_context_manager_yields_same_facade() -> None:
        """The context manager binds the facade itself as the ``as`` target."""
        with tests.ldap as client:
            tests.u.Tests.that(client is tests.ldap, eq=True)

    @staticmethod
    def test_context_manager_exit_leaves_facade_disconnected() -> None:
        """Leaving the context disconnects and keeps NOT_CONNECTED semantics."""
        with tests.ldap as client:
            tests.u.Tests.that(client.is_connected, eq=False)

        tests.u.Tests.that(tests.ldap.is_connected, eq=False)
        error = tests.u.Tests.fail(tests.ldap.execute())
        tests.u.Tests.that(
            error.lower(),
            contains=str(tests.c.Ldap.ErrorMessage.NOT_CONNECTED).lower(),
        )
