"""LDAP search result validation contracts.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import tests


def test_search_result_preserves_entry_and_roundtrips() -> None:
    """Validate entries through their native owner without copying instances."""
    entry = tests.m.Ldif.Entry.create(
        dn="cn=person,dc=example,dc=org", attributes={"cn": ["person"]}
    ).unwrap()
    result = tests.m.Ldap.SearchResult(
        entries=[entry],
        search_options=tests.m.Ldap.SearchOptions(base_dn="dc=example,dc=org"),
    )
    tests.tm.that(result.entries[0] is entry)
    restored = tests.m.Ldap.SearchResult.model_validate_json(result.model_dump_json())
    tests.tm.that(restored.entries[0].dn_str, eq=entry.dn_str)
