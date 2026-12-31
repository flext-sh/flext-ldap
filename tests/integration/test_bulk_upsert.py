"""Real LDAP batch reads, ordered waves and projection semantics.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Generator, Mapping
from contextlib import contextmanager
from uuid import uuid4

import pytest

import tests
from tests import c, m, p, t

pytestmark = [pytest.mark.integration, pytest.mark.docker]


def _person(
    dn: str, uid: str, *, cn: str = "Bulk Person", description: str | None = None
) -> p.Ldif.Entry:
    attrs = {
        "objectClass": list(c.Tests.ADD_WRAPPER_OBJECT_CLASSES),
        "uid": [uid],
        "cn": [cn],
        "sn": ["Bulk"],
    }
    if description is not None:
        attrs["description"] = [description]
    return m.Ldif.Entry(
        dn=m.Ldif.DN(value=dn), attributes=m.Ldif.Attributes(attributes=attrs)
    )


def _replace(
    dn: str,
    attribute: str,
    values: list[str],
    *,
    operation: c.Ldif.ChangeOperation = c.Ldif.ChangeOperation.REPLACE,
) -> p.Ldif.Entry:
    return m.Ldif.Entry(
        dn=m.Ldif.DN(value=dn),
        attributes=m.Ldif.Attributes(attributes={attribute: values}),
        changetype=c.Ldif.ChangeType.MODIFY,
        change_operations=[
            m.Ldif.ChangeOperation(
                operation=operation,
                attribute=attribute,
                values=[m.Ldif.ChangeOperationValue(value=value) for value in values],
            )
        ],
    )


@contextmanager
def _connected(
    config: Mapping[str, t.Scalar],
) -> Generator[tuple[p.Ldap.LdapClient, str]]:
    """Use only the selected service and an exclusively owned test subtree.

    Yields:
        The public client and UUID subtree; no Docker lifecycle is invoked here.

    Raises:
        TypeError: If the service fixture publishes a non-string base DN.

    """
    name = f"bulk-{uuid4().hex}"
    base_dn = config["base_dn"]
    if not isinstance(base_dn, str):
        msg = "The LDAP service fixture must publish a string base DN"
        raise TypeError(msg)
    root = f"ou={name},{base_dn}"
    with tests.FlextLdap() as client:
        tests.tm.ok(client.connect(tests.u.Tests.create_connection_config(config)))
        tests.tm.ok(
            client.add(
                m.Ldif.Entry(
                    dn=m.Ldif.DN(value=root),
                    attributes=m.Ldif.Attributes(
                        attributes={
                            "objectClass": ["top", "organizationalUnit"],
                            "ou": [name],
                        }
                    ),
                )
            )
        )
        try:
            yield client, root
        finally:
            tests.tm.ok(client.delete_subtree(root))


class TestsFlextLdapBulkIntegration:
    """Test public operations on a real server, never a protocol simulator."""

    @staticmethod
    def test_data_batch_preserves_counts_and_becomes_a_fixed_point(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """Planning writes nothing; application shares its preparation."""
        with _connected(ldap_container) as (client, root):
            stored = _person(f"uid=stored,{root}", "stored", cn="Before")
            changed = _person(stored.dn_str, "stored", cn="After")
            added = _person(f"uid=added,{root}", "added")
            tests.tm.ok(client.add(stored))
            baseline = tests.tm.ok(
                client.find_entry(stored.dn_str, attributes=["*", "+"])
            )
            batch = [stored, changed, added]
            plan = tests.tm.ok(client.plan_upsert(batch))
            tests.tm.that((plan.adds, plan.modifies, plan.unchanged), eq=(1, 1, 1))
            tests.tm.that(plan.added_dns, eq=(added.dn_str,))
            tests.tm.that(plan.modified_dns, eq=(stored.dn_str,))
            tests.tm.that(
                [value.entry.dn_str for value in plan.operations],
                eq=[value.dn_str for value in batch],
            )
            tests.tm.that(plan.operations[2].observed_entry, eq=None)
            tests.tm.that(plan.operations[2].changes, eq={})
            tests.tm.that(
                plan.operations[1].changes,
                eq={"cn": [(c.Ldap.ModifyOperation.REPLACE, ["After"])]},
            )
            before = tests.tm.ok(client.find_entry(stored.dn_str, attributes=["cn"]))
            tests.tm.that(before.entries[0].attributes_dict["cn"], eq=["Before"])
            observed = tests.tm.ok(
                client.find_entry(stored.dn_str, attributes=["*", "+"])
            )
            tests.tm.that(
                observed.entries[0].attributes_dict,
                eq=baseline.entries[0].attributes_dict,
            )
            applied = tests.tm.ok(client.batch_upsert(batch, stop_on_error=True))
            tests.tm.that(
                (applied.synced, applied.skipped, applied.failed), eq=(2, 1, 0)
            )
            again = tests.tm.ok(client.plan_upsert([changed, added]))
            tests.tm.that((again.adds, again.modifies, again.unchanged), eq=(0, 0, 2))

    @staticmethod
    def test_pipelined_reads_keep_presence_absence_and_order(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """Reads beyond several pipeline windows match each DN's own state."""
        with _connected(ldap_container) as (client, root):
            count = 2 * c.Ldap.MAX_OUTSTANDING_SEARCHES + 3
            batch = [
                _person(f"uid=read{i},{root}", f"read{i}", cn="Stored")
                for i in range(count)
            ]
            for entry in batch[::2]:
                tests.tm.ok(client.add(entry))
            absent = {entry.dn_str for entry in batch[1::2]}
            outcomes = tests.tm.ok(
                client.search_many([
                    m.Ldap.SearchOptions.base_scope(entry.dn_str) for entry in batch
                ])
            )
            tests.tm.that(outcomes, length=count)
            for index, (entry, found) in enumerate(zip(batch, outcomes, strict=True)):
                if index % 2:
                    tests.tm.fail(found)
                    tests.tm.ok(client.no_such_object_error(str(found.error)))
                    continue
                result = tests.tm.ok(found)
                tests.tm.that(
                    [value.dn_str for value in result.entries], eq=[entry.dn_str]
                )
                tests.tm.that(result.entries[0].attributes_dict["cn"], eq=["Stored"])
            for selection, counts in (
                (batch[::2], (0, 0, count // 2 + 1)),
                (batch[1::2], (count // 2, 0, 0)),
                (batch, (count // 2, 0, count // 2 + 1)),
            ):
                plan = tests.tm.ok(client.plan_upsert(selection))
                tests.tm.that((plan.adds, plan.modifies, plan.unchanged), eq=counts)
                tests.tm.that(
                    [value.entry.dn_str for value in plan.operations],
                    eq=[value.dn_str for value in selection],
                )
                tests.tm.that(
                    [value.observed_entry is None for value in plan.operations],
                    eq=[value.dn_str in absent for value in selection],
                )

    @staticmethod
    def test_repeated_modifies_read_fresh_ordered_waves(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """A later replace sees the preceding write, not its original snapshot."""
        with _connected(ldap_container) as (client, root):
            person = _person(f"uid=waves,{root}", "waves", description="Start")
            tests.tm.ok(client.add(person))
            values_by_wave: list[list[str]] = [["Middle"], ["Middle"], ["Final"], []]
            batch = [
                _replace(person.dn_str, "description", values)
                for values in values_by_wave
            ]
            plan = tests.tm.ok(client.plan_upsert(batch))
            tests.tm.that((plan.modifies, plan.unchanged), eq=(3, 1))
            observations = [
                value.observed_entry.attributes_dict.get("description")
                if value.observed_entry is not None
                else None
                for value in plan.operations
            ]
            tests.tm.that(
                observations, eq=[["Start"], ["Middle"], ["Middle"], ["Final"]]
            )
            tests.tm.that(plan.operations[0].observation_is_projected, eq=False)
            tests.tm.that(plan.operations[2].observation_is_projected, eq=True)
            before = tests.tm.ok(
                client.find_entry(person.dn_str, attributes=["description"])
            )
            tests.tm.that(
                before.entries[0].attributes_dict["description"], eq=["Start"]
            )
            applied = tests.tm.ok(client.batch_upsert(batch, stop_on_error=True))
            tests.tm.that((applied.synced, applied.skipped), eq=(3, 1))
            after = tests.tm.ok(
                client.find_entry(person.dn_str, attributes=["description"])
            )
            tests.tm.fail(bool(after.entries[0].attributes_dict.get("description")))

    @staticmethod
    def test_native_add_and_delete_values_match_apply(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """Expose exact native value operations without writing during planning."""
        with _connected(ldap_container) as (client, root):
            person = _person(f"uid=values,{root}", "values", description="First")
            tests.tm.ok(client.add(person))
            batch = [
                _replace(
                    person.dn_str,
                    "description",
                    ["First", "Second"],
                    operation=c.Ldif.ChangeOperation.ADD,
                ),
                _replace(
                    person.dn_str,
                    "description",
                    ["First"],
                    operation=c.Ldif.ChangeOperation.DELETE,
                ),
                _replace(person.dn_str, "description", ["Second"]),
            ]
            plan = tests.tm.ok(client.plan_upsert(batch))
            tests.tm.that(
                [value.changes for value in plan.operations],
                eq=[
                    {"description": [(c.Ldap.ModifyOperation.ADD, ["Second"])]},
                    {"description": [(c.Ldap.ModifyOperation.DELETE, ["First"])]},
                    {},
                ],
            )
            before = tests.tm.ok(
                client.find_entry(person.dn_str, attributes=["description"])
            )
            tests.tm.that(
                before.entries[0].attributes_dict["description"], eq=["First"]
            )
            applied = tests.tm.ok(client.batch_upsert(batch, stop_on_error=True))
            tests.tm.that(
                (applied.synced, applied.skipped), eq=(plan.modifies, plan.unchanged)
            )
            after = tests.tm.ok(
                client.find_entry(person.dn_str, attributes=["description"])
            )
            tests.tm.that(
                after.entries[0].attributes_dict["description"], eq=["Second"]
            )

    @staticmethod
    def test_multivalued_escaped_rdns_and_missing_parent(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """RDN filters cannot make another matching entry count as this DN."""
        with _connected(ldap_container) as (client, root):
            person = _person(
                r"cn=Comma\, Plus\+ Name+uid=multi," + root,
                "multi",
                cn="Comma, Plus+ Name",
            )
            tests.tm.ok(client.add(person))
            extra = _person(f"cn=unrelated,{root}", "multi", cn="unrelated")
            extra_attrs = dict(extra.attributes_dict)
            extra_attrs["cn"] = ["unrelated", "Comma, Plus+ Name"]
            tests.tm.ok(
                client.add(
                    extra.model_copy(
                        update={"attributes": m.Ldif.Attributes(attributes=extra_attrs)}
                    )
                )
            )
            alternate = person.model_copy(
                update={
                    "dn": m.Ldif.DN(value=r"uid=multi+cn=Comma\2c Plus\2b Name," + root)
                }
            )
            absent = _person(f"uid=absent,{root}", "absent")
            plan = tests.tm.ok(client.plan_upsert([alternate, absent]))
            tests.tm.that((plan.adds, plan.modifies, plan.unchanged), eq=(1, 0, 1))
            missing_parent = f"ou=missing,{root}"
            missing = tests.tm.ok(
                client.plan_upsert([
                    _person(f"uid=one,{missing_parent}", "one"),
                    _person(f"uid=two,{missing_parent}", "two"),
                ])
            )
            tests.tm.that((missing.adds, missing.modifies), eq=(2, 0))

    @staticmethod
    def test_native_usage_separates_operational_and_new_user_attributes(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """Projection preserves operational fields outside the user view."""
        with _connected(ldap_container) as (client, root):
            person = _person(f"uid=usage,{root}", "usage")
            tests.tm.ok(client.add(person))
            tests.tm.fail(tests.tm.ok(client.is_user_attribute("entryUUID")))
            tests.tm.ok(tests.tm.ok(client.is_user_attribute("description")))
            original = tests.tm.ok(
                client.find_entry(person.dn_str, attributes=["entryUUID"])
            )
            original_uuid = list(original.entries[0].attributes_dict["entryUUID"])
            batch = [
                _replace(person.dn_str, "entryUUID", [str(uuid4())]),
                person,
                _person(person.dn_str, "usage", description="Declared only"),
                person,
            ]
            plan = tests.tm.ok(client.plan_upsert(batch))
            tests.tm.that((plan.modifies, plan.unchanged), eq=(3, 1))
            unchanged = tests.tm.ok(
                client.find_entry(
                    person.dn_str, attributes=["entryUUID", "description"]
                )
            )
            tests.tm.that(
                unchanged.entries[0].attributes_dict["entryUUID"], eq=original_uuid
            )
            tests.tm.fail(bool(unchanged.entries[0].attributes_dict.get("description")))

    @staticmethod
    def test_first_write_error_stops_without_positive_batch_result(
        ldap_container: Mapping[str, t.Scalar],
    ) -> None:
        """The actual LDAP failure stops subsequent writes in the same wave."""
        with _connected(ldap_container) as (client, root):
            first = _person(f"uid=first,{root}", "first")
            bad = _person(f"uid=bad,{root}", "bad")
            attrs = dict(bad.attributes_dict)
            attrs["objectClass"].append("unregisteredBulkClass" + uuid4().hex)
            bad = bad.model_copy(
                update={"attributes": m.Ldif.Attributes(attributes=attrs)}
            )
            last = _person(f"uid=last,{root}", "last")
            result = client.batch_upsert([first, bad, last], stop_on_error=True)
            tests.tm.fail(result)
            tests.tm.that(
                tests.tm.ok(client.find_entry(first.dn_str)).entries, length=1
            )
            tests.tm.that(tests.tm.ok(client.find_entry(last.dn_str)).entries, length=0)
