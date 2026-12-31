"""A search may select an attribute the server schema does not define.

RFC 4511 §4.5.1.8: a server ignores an attribute description it does not
recognize, so the search answers with the attributes it knows. ldap3 refuses
such a selection on the client once the schema is loaded; the adapter keeps
the protocol behaviour. A consumer comparing a directory with entries of a
newer schema (a migration preview) depends on it.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import uuid4

import pytest

import tests

if TYPE_CHECKING:
    from collections.abc import Mapping

    from tests import t


pytestmark = [pytest.mark.integration, pytest.mark.docker]


class TestsFlextLdapSearchUnknownAttribute:
    """An undefined attribute in the selection does not fail the search."""

    @staticmethod
    def test_search_answers_the_known_attributes(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """The entry comes back with ``cn``; the undefined attribute is absent."""
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        identifier = f"flext-ldap-unknown-attr-{uuid4().hex}"
        dn = f"uid={identifier},{base_dn}"
        entry = tests.u.Tests.user_entry(dn, identifier)
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            tests.tm.ok(tests.ldap.add(entry))
            found = tests.ldap.search(
                tests.m.Ldap.SearchOptions(
                    base_dn=base_dn,
                    filter_str=f"(uid={identifier})",
                    scope=tests.c.Ldap.SearchScope.SUBTREE,
                    attributes=["cn", "flextUndefinedAttribute20261115"],
                )
            )
            tests.tm.ok(found)
            entries = tests.tm.not_none(found.value).entries
            tests.tm.that(len(entries), eq=1)
            stored = tests.tm.not_none(entries[0].attributes).attributes
            tests.tm.that(list(stored.get("cn", [])), eq=[identifier])
            tests.tm.that("flextUndefinedAttribute20261115" in stored, eq=False)
        finally:
            _ = tests.ldap.delete(dn)
            tests.ldap.disconnect()
