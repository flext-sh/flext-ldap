"""Unit tests for flext_ldap.services.operations.FlextLdap.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra
import pytest

import tests
from tests import c, p, t

pytestmark = pytest.mark.unit


class TestsFlextLdap:
    """Public behavior tests for FlextLdap."""

    @staticmethod
    def _entry(dn: str) -> p.Ldif.Entry:
        return tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=dn),
            attributes=tests.m.Ldif.Attributes(attributes={}, attribute_metadata={}),
            domain_events=[],
        )

    @staticmethod
    def test_is_connected_not_connected() -> None:
        """Verify is connected not connected."""
        operations = tests.FlextLdap()
        tests.u.Tests.that(not operations.is_connected, eq=True)

    @pytest.mark.parametrize(
        ("error_message", "expected"),
        list(c.Tests.OPERATIONS_ERROR_DETECTION_SCENARIOS.items()),
    )
    @staticmethod
    def test_already_exists_error_detection(
        error_message: str,
        *,
        expected: bool,
    ) -> None:
        """Verify already exists error detection."""
        result = tests.FlextLdap.already_exists_error(error_message)
        tests.u.Tests.that(result, eq=expected)

    @staticmethod
    def test_execute_method_returns_failure_when_not_connected() -> None:
        """Verify execute method returns failure when not connected."""
        operations = tests.FlextLdap()
        result = operations.execute()
        tests.u.Tests.fail(result)

    @staticmethod
    def test_search_without_connection_returns_failure() -> None:
        """Verify search without connection returns failure."""
        operations = tests.FlextLdap()
        search_options = tests.m.Ldap.SearchOptions(
            base_dn=c.Tests.RFC_DEFAULT_BASE_DN,
            filter_str=c.Tests.RFC_DEFAULT_FILTER,
            scope=c.Ldap.SearchScope.SUBTREE.value,
        )
        result = operations.search(search_options)
        tests.u.Tests.fail(result)

    @staticmethod
    def test_search_invalid_base_dn_returns_failure() -> None:
        """Verify search invalid base dn returns failure."""
        operations = tests.FlextLdap()
        search_options = tests.m.Ldap.SearchOptions(
            base_dn=c.Tests.MODELS_INVALID_DN_FORMAT,
            filter_str=c.Ldap.ALL_ENTRIES_FILTER,
            scope=c.Ldap.SearchScope.SUBTREE.value,
        )

        error = tests.u.Tests.fail(operations.search(search_options))
        tests.u.Tests.that(error, contains="Invalid base DN")

    def test_add_without_connection_returns_failure(self) -> None:
        """Verify add without connection returns failure."""
        operations = tests.FlextLdap()
        result = operations.add(self._entry(c.Tests.ENTRY_DN_TEST_EXAMPLE))
        tests.u.Tests.fail(result)

    @pytest.mark.parametrize("source", ["oid", "oud"])
    def test_add_converts_a_foreign_entry_before_the_connection(
        self, source: str
    ) -> None:
        """An entry of another server is converted, then stops at the connection."""
        operations = tests.FlextLdap()
        plain = self._entry(c.Tests.ENTRY_DN_TEST_EXAMPLE)
        foreign = tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ENTRY_DN_TEST_EXAMPLE),
            attributes=tests.m.Ldif.Attributes(attributes={}, attribute_metadata={}),
            metadata=tests.m.Ldif.ServerMetadata(server_type=source),
            domain_events=[],
        )

        expected = tests.u.Tests.fail(operations.add(plain))
        error = tests.u.Tests.fail(operations.add(foreign))
        tests.u.Tests.that(error, eq=expected)

    @staticmethod
    def test_delete_without_connection_returns_failure() -> None:
        """Verify delete without connection returns failure."""
        operations = tests.FlextLdap()
        result = operations.delete(c.Tests.ENTRY_DN_TEST_EXAMPLE)
        tests.u.Tests.fail(result)

    @staticmethod
    def test_modify_without_connection_returns_failure() -> None:
        """Verify modify without connection returns failure."""
        operations = tests.FlextLdap()
        changes: t.Ldap.OperationChanges = {
            "cn": [(int(c.Ldap.ModifyOperation.REPLACE), [c.Tests.STRING_SIMPLE])],
        }

        result = operations.modify(c.Tests.ENTRY_DN_TEST_EXAMPLE, changes)
        tests.u.Tests.fail(result)

    def test_batch_upsert_stop_on_error_returns_failure(self) -> None:
        """Verify batch upsert stop on error returns failure."""
        operations = tests.FlextLdap()
        entries = [
            self._entry(c.Tests.SYNC_FACADE_TEST_USER_DN),
            self._entry(c.Tests.ENTRY_DN_TEST_EXAMPLE),
        ]

        expected = tests.u.Tests.fail(operations.upsert(entries[0]))
        error = tests.u.Tests.fail(operations.batch_upsert(entries, stop_on_error=True))
        tests.u.Tests.that(error, eq=expected)

    def test_batch_upsert_all_failed_returns_failure(self) -> None:
        """Verify batch upsert all failed returns failure."""
        operations = tests.FlextLdap()
        entries = [self._entry(c.Tests.SYNC_FACADE_TEST_USER_DN)]

        error = tests.u.Tests.fail(
            operations.batch_upsert(entries, stop_on_error=False)
        )
        tests.u.Tests.that(
            error,
            contains=c.Tests.OPERATIONS_BATCH_ALL_FAILED_FRAGMENT,
        )

    @staticmethod
    def test_upsert_schema_modify_missing_dn_returns_failure() -> None:
        """A native modify record still requires the target DN."""
        operations = tests.FlextLdap()
        entry = tests.m.Ldif.Entry(
            dn=None,
            changetype=c.Ldif.ChangeType.MODIFY,
            attributes=tests.m.Ldif.Attributes(
                attributes={"cn": [c.Tests.STRING_SIMPLE]}
            ),
            change_operations=[
                tests.m.Ldif.ChangeOperation(
                    operation=c.Ldif.ChangeOperation.ADD,
                    attribute="cn",
                    values=[
                        tests.m.Ldif.ChangeOperationValue(value=c.Tests.STRING_SIMPLE)
                    ],
                )
            ],
        )
        error = tests.u.Tests.fail(operations.upsert(entry))
        tests.u.Tests.that(error, contains="Upsert entry missing DN")

    @pytest.mark.parametrize(
        "case",
        [
            case
            for case in c.Tests.EntryOperationCase
            if case is not c.Tests.EntryOperationCase.INVALID_DN
        ],
    )
    def test_add_with_dn_variations_returns_failure_not_connected(
        self,
        case: c.Tests.EntryOperationCase,
    ) -> None:
        """Test add operation with constructible DN formats (not connected scenario).

        INVALID_DN is excluded: an Entry cannot be constructed with an RFC 4514
        invalid DN (the DN model correctly rejects it at construction time), so
        the invalid-DN case is a model-validation concern, not an add-not-connected
        concern. ``test_invalid_dn_rejected_by_model`` covers that contract.
        """
        operations = tests.FlextLdap()
        dn = c.Tests.ENTRY_DN_SCENARIOS[case]
        result = operations.add(self._entry(dn))
        tests.u.Tests.fail(result)

    @staticmethod
    def test_invalid_dn_rejected_by_model() -> None:
        """An RFC 4514 invalid DN is rejected at model-construction time."""
        invalid_dn = c.Tests.ENTRY_DN_SCENARIOS[c.Tests.EntryOperationCase.INVALID_DN]
        with flext_infra.FlextInfraTestRunner.nodes.raises(c.ValidationError):
            tests.m.Ldif.DN(value=invalid_dn)

    @staticmethod
    @pytest.mark.parametrize("case", c.Tests.EntryOperationCase)
    def test_delete_with_dn_variations_returns_failure_not_connected(
        case: c.Tests.EntryOperationCase,
    ) -> None:
        """Test delete operation with various DN formats (not connected scenario)."""
        operations = tests.FlextLdap()
        dn = c.Tests.ENTRY_DN_SCENARIOS[case]
        result = operations.delete(dn)
        tests.u.Tests.fail(result)

    @staticmethod
    @pytest.mark.parametrize("case", c.Tests.SearchFilterCase)
    def test_search_with_filter_variations_returns_failure_not_connected(
        case: c.Tests.SearchFilterCase,
    ) -> None:
        """Test search operation with various filter types (not connected scenario)."""
        operations = tests.FlextLdap()
        search_filter = c.Tests.SEARCH_FILTER_SCENARIOS_ADVANCED[case]
        search_options = tests.m.Ldap.SearchOptions(
            base_dn=c.Tests.RFC_DEFAULT_BASE_DN,
            filter_str=search_filter,
            scope=c.Ldap.SearchScope.SUBTREE.value,
        )
        result = operations.search(search_options)
        tests.u.Tests.fail(result)

    @staticmethod
    @pytest.mark.parametrize("case", c.Tests.SearchScopeCase)
    def test_search_with_scope_variations_returns_failure_not_connected(
        case: c.Tests.SearchScopeCase,
    ) -> None:
        """Test search operation with various scope types (not connected scenario)."""
        operations = tests.FlextLdap()
        scope_str = c.Tests.SEARCH_SCOPE_SCENARIOS[case]
        search_options = tests.m.Ldap.SearchOptions(
            base_dn=c.Tests.RFC_DEFAULT_BASE_DN,
            filter_str=c.Tests.RFC_DEFAULT_FILTER,
            scope=scope_str,
        )
        result = operations.search(search_options)
        tests.u.Tests.fail(result)

    @staticmethod
    @pytest.mark.parametrize("case", c.Tests.SearchSizeCase)
    def test_search_with_size_limit_variations_returns_failure_not_connected(
        case: c.Tests.SearchSizeCase,
    ) -> None:
        """Test search operation with various size limits (not connected scenario)."""
        operations = tests.FlextLdap()
        size_limit = c.Tests.SEARCH_SIZE_SCENARIOS[case]
        search_options = tests.m.Ldap.SearchOptions(
            base_dn=c.Tests.RFC_DEFAULT_BASE_DN,
            filter_str=c.Tests.RFC_DEFAULT_FILTER,
            scope=c.Ldap.SearchScope.SUBTREE.value,
            size_limit=size_limit,
        )
        result = operations.search(search_options)
        tests.u.Tests.fail(result)

    @staticmethod
    def test_batch_upsert_empty_batch_returns_success() -> None:
        """Test batch_upsert with empty entry list (not connected scenario)."""
        operations = tests.FlextLdap()
        entries: list[p.Ldif.Entry] = []
        result = operations.batch_upsert(entries, stop_on_error=False)
        tests.u.Tests.ok(result)
