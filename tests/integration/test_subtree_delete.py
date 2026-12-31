"""Docker integration tests for subtree deletion and dry upsert planning.

Exercises the public ``ldap`` facade against the real LDAP container:
deepest-first deletion semantics, typed absent-base failure, and the
read-only upsert plan (directory provably unchanged).

Copyright (c) 2025 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import uuid4

import pytest

import tests

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from tests import p, t


pytestmark = [pytest.mark.integration, pytest.mark.docker]


def _ou_entry(dn: str, ou: str) -> p.Ldif.Entry:
    """Build an organizationalUnit entry for the real directory.

    Returns:
        The resulting ``m.Ldif.Entry``.

    """
    return tests.m.Ldif.Entry(
        dn=tests.m.Ldif.DN(value=dn),
        attributes=tests.m.Ldif.Attributes.model_validate({
            "attributes": {"objectClass": ["organizationalUnit", "top"], "ou": [ou]},
            "attribute_metadata": {},
            "metadata": None,
        }),
        changetype=None,
        metadata=None,
        validation_metadata=None,
        domain_events=[],
    )


def _modify_add_entry(dn: str, attribute: str, value: str) -> p.Ldif.Entry:
    """Build a ``changetype: modify`` entry adding one attribute value.

    The shape is the one the flext-ldif parser produces for an LDIF
    ``changetype: modify`` / ``add:`` record: a MODIFY changetype carrying
    native change operations, never the directives as attribute names.

    Returns:
        The resulting ``m.Ldif.Entry``.

    """
    return tests.m.Ldif.Entry(
        dn=tests.m.Ldif.DN(value=dn),
        attributes=tests.m.Ldif.Attributes(attributes={attribute: [value]}),
        changetype=tests.c.Ldif.ChangeType.MODIFY,
        change_operations=[
            tests.m.Ldif.ChangeOperation(
                operation=tests.c.Ldif.ChangeOperation.ADD,
                attribute=attribute,
                values=[tests.m.Ldif.ChangeOperationValue(value=value)],
            )
        ],
    )


def _attribute_values(dn: str, attribute: str) -> Sequence[str]:
    """Read one attribute of one entry through the public ``find_entry``.

    Returns:
        The resulting ``Sequence[str]``.

    """
    found = tests.ldap.find_entry(dn, attributes=[attribute])
    tests.tm.ok(found)
    tests.tm.that(len(found.value.entries), eq=1)
    attributes = tests.tm.not_none(found.value.entries[0].attributes)
    return list(attributes.attributes.get(attribute, []))


class TestsFlextLdapSubtreeDeleteIntegration:
    """Subtree deletion through the public facade against a real directory."""

    @staticmethod
    def test_removes_children_first_and_reports_count(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A three-level tree is deleted deepest-first with deleted_count=3."""
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        token = f"st{uuid4().hex[:10]}"
        root_dn = f"ou={token},{base_dn}"
        child_dn = f"ou=leaf,{root_dn}"
        leaf_dn = f"cn=user,{child_dn}"
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            tests.tm.ok(tests.ldap.add(_ou_entry(root_dn, token)))
            tests.tm.ok(tests.ldap.add(_ou_entry(child_dn, "leaf")))
            identifier = f"st-{uuid4().hex[:8]}"
            tests.tm.ok(
                tests.ldap.add(
                    tests.u.Tests.user_entry(leaf_dn, identifier, cn="Stored Name")
                )
            )

            result = tests.ldap.delete_subtree(root_dn)

            tests.tm.ok(result)
            tests.tm.that(result.value.deleted_count, eq=3)
            tests.tm.that(result.value.base_dn, eq=root_dn)
            absent = tests.ldap.search(tests.m.Ldap.SearchOptions.base_scope(root_dn))
            tests.tm.ok(absent.failure)
            residue = tests.ldap.search(
                tests.m.Ldap.SearchOptions(
                    base_dn=base_dn,
                    filter_str=f"(ou={token})",
                    scope=tests.c.Ldap.SearchScope.SUBTREE,
                    attributes=["ou"],
                ),
            )
            tests.tm.ok(residue)
            tests.tm.that(len(residue.value.entries), eq=0)
        finally:
            _ = tests.ldap.delete_subtree(root_dn)
            tests.ldap.disconnect()

    @staticmethod
    def test_absent_base_returns_typed_failure(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """Deleting a subtree whose base does not exist fails naming the DN."""
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        absent_dn = f"ou=absent{uuid4().hex[:8]},{base_dn}"
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            result = tests.ldap.delete_subtree(absent_dn)
            tests.tm.ok(result.failure)
            tests.tm.ok(absent_dn in str(result.error))
        finally:
            tests.ldap.disconnect()


class TestsFlextLdapPlanUpsertIntegration:
    """Dry-run planning through the public facade against a real directory."""

    @staticmethod
    def test_plan_counts_and_directory_stays_unchanged(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """Plans 1 add / 1 modify / 1 unchanged and writes nothing."""
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        identifier = f"pl-{uuid4().hex[:8]}"
        stored_dn = f"uid={identifier},{base_dn}"
        new_dn = f"uid=planned-{identifier},{base_dn}"
        stored = tests.u.Tests.user_entry(stored_dn, identifier, cn="Stored Name")
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            tests.tm.ok(tests.ldap.add(stored))

            plan_result = tests.ldap.plan_upsert([
                stored,
                tests.u.Tests.user_entry(stored_dn, identifier, cn="Desired Name"),
                tests.u.Tests.user_entry(new_dn, f"planned-{identifier}", cn="Fresh"),
            ])

            tests.tm.ok(plan_result)
            tests.tm.that(plan_result.value.adds, eq=1)
            tests.tm.that(plan_result.value.modifies, eq=1)
            tests.tm.that(plan_result.value.unchanged, eq=1)

            stored_now = tests.ldap.search(
                tests.m.Ldap.SearchOptions(
                    base_dn=stored_dn,
                    filter_str=f"(uid={identifier})",
                    scope=tests.c.Ldap.SearchScope.BASE,
                    attributes=["cn"],
                ),
            )
            tests.tm.ok(stored_now)
            tests.tm.that(len(stored_now.value.entries), eq=1)
            cn_values = tests.tm.not_none(
                stored_now.value.entries[0].attributes,
            ).attributes.get("cn", [])
            tests.tm.ok("Stored Name" in cn_values)

            fresh_now = tests.ldap.search(
                tests.m.Ldap.SearchOptions(
                    base_dn=base_dn,
                    filter_str=f"(uid=planned-{identifier})",
                    scope=tests.c.Ldap.SearchScope.SUBTREE,
                    attributes=["cn"],
                ),
            )
            tests.tm.ok(fresh_now)
            tests.tm.that(len(fresh_now.value.entries), eq=0)
        finally:
            _ = tests.ldap.delete(stored_dn)
            tests.ldap.disconnect()

    @staticmethod
    def test_modify_entries_plan_as_the_write_path_applies_them(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A modify-add entry plans as one modify.

        Applying the batch matches the plan.
        """
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        identifier = f"pm-{uuid4().hex[:8]}"
        stored_dn = f"uid={identifier},{base_dn}"
        new_dn = f"uid=planned-{identifier},{base_dn}"
        description = f"planned {identifier}"
        stored = tests.u.Tests.user_entry(stored_dn, identifier, cn="Stored Name")
        batch = [
            stored,
            tests.u.Tests.user_entry(new_dn, f"planned-{identifier}", cn="Fresh"),
            _modify_add_entry(stored_dn, "description", description),
        ]
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            tests.tm.ok(tests.ldap.add(stored))

            plan_result = tests.ldap.plan_upsert(batch)

            tests.tm.ok(plan_result)
            plan = plan_result.value
            tests.tm.that((plan.adds, plan.modifies, plan.unchanged), eq=(1, 1, 1))
            tests.tm.that(_attribute_values(stored_dn, "description"), eq=[])
            absent = tests.ldap.find_entry(new_dn)
            tests.tm.ok(absent)
            tests.tm.that(len(absent.value.entries), eq=0)

            applied = tests.ldap.batch_upsert(batch, stop_on_error=True)

            tests.tm.ok(applied)
            tests.tm.that(applied.value.synced, eq=plan.adds + plan.modifies)
            tests.tm.that(applied.value.skipped, eq=plan.unchanged)
            tests.tm.that(_attribute_values(stored_dn, "description"), eq=[description])
        finally:
            _ = tests.ldap.delete(new_dn)
            _ = tests.ldap.delete(stored_dn)
            tests.ldap.disconnect()


class TestsFlextLdapFindEntryIntegration:
    """Absence-aware single-entry reads against a real directory."""

    @staticmethod
    def test_absent_entry_is_an_empty_result(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A DN that does not exist reads as a successful empty result."""
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        absent_dn = f"uid=absent-{uuid4().hex[:8]},{base_dn}"
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            found = tests.ldap.find_entry(absent_dn)
            tests.tm.ok(found)
            tests.tm.that(len(found.value.entries), eq=0)
        finally:
            tests.ldap.disconnect()

    @staticmethod
    def test_present_entry_reads_the_requested_attributes(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A present entry is returned with the attributes asked for."""
        conn_config = tests.u.Tests.create_connection_config(ldap_container)
        base_dn = str(ldap_container["base_dn"])
        identifier = f"fe-{uuid4().hex[:8]}"
        stored_dn = f"uid={identifier},{base_dn}"
        tests.tm.ok(tests.ldap.connect(conn_config))
        try:
            tests.tm.ok(
                tests.ldap.add(
                    tests.u.Tests.user_entry(stored_dn, identifier, cn="Found Name")
                )
            )
            tests.tm.that(_attribute_values(stored_dn, "cn"), eq=["Found Name"])
        finally:
            _ = tests.ldap.delete(stored_dn)
            tests.ldap.disconnect()
