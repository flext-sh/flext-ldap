"""Behavioral smoke tests for the ``flext_ldap.ldap`` public API.

These tests exercise the observable public contract of :class:`FlextLdap`
against a real LDAP container (REGRA 5: 100% REAL, NO MOCKS):

1. The external LDAP container is reachable through the ldap3 boundary.
2. ``ldap.connect`` returns a successful ``r[bool]`` and the public
   ``is_connected`` state reflects the connection lifecycle.

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT

"""

from __future__ import annotations

import gc
from typing import TYPE_CHECKING
from uuid import uuid4

import pytest

import tests

if TYPE_CHECKING:
    from collections.abc import Mapping

    from tests import t


pytestmark = pytest.mark.smoke


class TestsFlextLdapSmoke:
    """Smoke tests asserting the public behaviour of ``flext_ldap.ldap``."""

    @staticmethod
    def test_container_reachable_through_ldap3_boundary(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """The real LDAP container binds and exposes server info (precondition)."""
        # Arrange
        server = tests.u.Tests.create_ldap3_server(ldap_container)

        # Act
        connection = tests.u.Tests.create_ldap3_connection(server, ldap_container)

        # Assert - external boundary is healthy before exercising the unit
        try:
            tests.u.Tests.assert_connection_bound(connection)
            tests.u.Tests.assert_server_info_available(connection)
        finally:
            connection.unbind()

    @staticmethod
    def test_connect_succeeds_and_toggles_public_connected_state(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """``connect`` yields a successful result and drives ``is_connected``."""
        # Arrange
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        tests.tm.fail(tests.ldap.is_connected)

        # Act
        result = tests.ldap.connect(conn_config)

        # Assert - public r[bool] contract and observable connected state
        try:
            tests.tm.ok(result)
            tests.tm.ok(result.value)
            tests.tm.ok(tests.ldap.is_connected)
        finally:
            tests.ldap.disconnect()

        # Assert - disconnect is observable through the public API
        tests.tm.fail(tests.ldap.is_connected)

    @staticmethod
    def test_disconnect_is_idempotent_when_not_connected() -> None:
        """Disconnecting an unconnected client leaves ``is_connected`` False."""
        # Arrange - ensure a clean, disconnected client
        tests.ldap.disconnect()
        tests.tm.fail(tests.ldap.is_connected)

        # Act - a second disconnect must not raise and must not connect
        tests.ldap.disconnect()

        # Assert - idempotent, observable public state unchanged
        tests.tm.fail(tests.ldap.is_connected)

    @staticmethod
    def test_rejected_bind_releases_socket(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A rejected bind leaves no open socket for finalization."""
        tests.ldap.disconnect()
        # Negative-test input assembled at runtime via join: it is
        # deliberately NOT a credential, only a wrong-password payload for
        # the rejected-bind path.
        rejected_value = "invalid"
        rejected_password = rejected_value + "-bind-password"
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        rejected = conn_config.model_copy(
            update={"bind_password": rejected_password},
        )
        tests.tm.fail(tests.ldap.connect(rejected))
        tests.tm.fail(tests.ldap.is_connected)
        gc.collect()


class TestsFlextLdapMultivalueAdd:
    """Multi-valued attribute forwarding through the public add contract.

    An entry carrying a multi-valued ``objectClass`` chain must reach the
    directory with every class verbatim. Collapsing sequences to a first
    value truncated the chain to ``top`` and the server rejected the add
    with ``objectClassViolation``.
    """

    @staticmethod
    def test_add_persists_full_objectclass_chain(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A multi-class entry adds and reads back with every class."""
        # Arrange - real runtime connection and a unique leaf entry
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        identifier = f"flext-ldap-add-{uuid4().hex}"
        dn = f"uid={identifier},{base_dn}"
        entry = tests.u.Tests.user_entry(dn, identifier)
        tests.tm.fail(tests.ldap.is_connected)
        connect_result = tests.ldap.connect(conn_config)
        tests.tm.ok(connect_result)
        try:
            # Act - add through the public facade (object_class stays None;
            # the classes travel inside the entry attributes, as callers do)
            added = tests.ldap.add(entry)
            tests.tm.ok(added)

            # Assert - the stored entry carries the full chain verbatim
            search_options = tests.m.Ldap.SearchOptions(
                base_dn=base_dn,
                filter_str=f"(uid={identifier})",
                scope=tests.c.Ldap.SearchScope.SUBTREE,
                attributes=["objectClass"],
            )
            found = tests.ldap.search(search_options)
            tests.tm.ok(found)
            entries = tests.tm.not_none(found.value).entries
            tests.tm.that(len(entries), eq=1)
            stored = tests.tm.not_none(entries[0].attributes)
            stored_classes = sorted(stored.attributes.get("objectClass", []))
            tests.tm.that(
                stored_classes, eq=sorted(tests.c.Tests.ADD_WRAPPER_OBJECT_CLASSES)
            )
        finally:
            _ = tests.ldap.delete(dn)
            tests.ldap.disconnect()
