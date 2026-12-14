"""Behavioral unit tests for flext_ldap.adapters.entry.FlextLdapEntryAdapter.

Architecture: Single class per module following FLEXT patterns.
Assertions target the observable public contract only:
- ``r[T]`` success/failure outcomes of the conversion methods.
- Public model state of the produced ``m.Ldif.Entry`` (dn, attributes, metadata).
- Value/return contracts of ``execute`` and ``ldif_entry_to_ldap3_attributes``.

No private attribute/method access, no internal-collaborator spying, no
patching of the unit under test. The only test double is a structural ldap3
Entry standing in for the genuine external ldap3 boundary.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

import pytest

import tests
from flext_ldap import adapters
from tests import c

if TYPE_CHECKING:
    from tests import p, t


pytestmark = pytest.mark.unit


class TestsFlextLdapEntryAdapter:
    """Behavioral contract tests for FlextLdapEntryAdapter conversions."""

    class _Ldap3Attribute:
        """Structural stand-in for one external ldap3 attribute object."""

        def __init__(self, values: t.Ldap.Ldap3AttributeValues) -> None:
            self._values = values

        @property
        def values(self) -> t.Ldap.Ldap3AttributeValues:
            return self._values

        @property
        def value(self) -> t.Ldap.Ldap3EntryValue:
            return self._values[0] if self._values else ""

    class _Ldap3Entry:
        """Structural stand-in for the external ldap3 Entry boundary.

        Implements the ``p.Ldif.Ldap3Entry`` structural contract. Not a mock of
        the unit under test.
        """

        def __init__(self, dn: str, attributes: t.Ldap.Ldap3AttributeDict) -> None:
            self._dn = dn
            self._attributes = attributes

        @property
        def entry_dn(self) -> str:
            return self._dn

        @property
        def entry_attributes(self) -> Sequence[str]:
            return tuple(self._attributes)

        @property
        def entry_attributes_as_dict(self) -> t.Ldap.Ldap3AttributeDict:
            return self._attributes

        def __getitem__(
            self,
            attribute_name: str,
        ) -> TestsFlextLdapEntryAdapter._Ldap3Attribute:
            return TestsFlextLdapEntryAdapter._Ldap3Attribute(
                self._attributes[attribute_name] or (),
            )

    @staticmethod
    def _ldif_entry(attributes: Mapping[str, Sequence[str]]) -> p.Ldif.Entry:
        """Build an ``m.Ldif.Entry`` via the public model API.

        Returns:
            The resulting ``m.Ldif.Entry``.

        """
        return tests.m.Ldif.Entry(
            dn=tests.m.Ldif.DN(value=c.Tests.ENTRY_DN_USER_EXAMPLE),
            attributes=tests.m.Ldif.Attributes(
                attributes={key: list(values) for key, values in attributes.items()},
                attribute_metadata={},
            ),
            domain_events=[],
        )

    # ------------------------------------------------------------------
    # execute() — s protocol contract
    # ------------------------------------------------------------------

    @staticmethod
    def test_execute_reports_adapter_ready() -> None:
        """Verify execute reports adapter ready."""
        adapter = adapters.FlextLdapEntryAdapter()

        result = adapter.execute()

        tests.tm.ok(tests.u.Tests.ok(result))

    # ------------------------------------------------------------------
    # ldif_entry_to_ldap3_attributes() — LDIF -> ldap3 attributes
    # ------------------------------------------------------------------

    @pytest.mark.parametrize(
        "attributes",
        [
            {"cn": (c.ContextScope.USER,), "sn": ("Doe",)},
            {"cn": (c.ContextScope.USER,)},
            {"objectClass": ("top", "person"), "cn": (c.ContextScope.USER,)},
        ],
    )
    def test_ldif_to_ldap3_attributes_preserves_names_and_values(
        self,
        attributes: Mapping[str, Sequence[str]],
    ) -> None:
        """Verify ldif to ldap3 attributes preserves names and values."""
        adapter = adapters.FlextLdapEntryAdapter()
        entry = self._ldif_entry(attributes)

        result = adapter.ldif_entry_to_ldap3_attributes(entry)

        converted = tests.u.Tests.ok(result)
        tests.u.Tests.that(
            converted,
            keys=list(attributes),
            kv={key: list(values) for key, values in attributes.items()},
        )

    def test_ldif_to_ldap3_attributes_empty_returns_failure(self) -> None:
        """Verify ldif to ldap3 attributes empty returns failure."""
        adapter = adapters.FlextLdapEntryAdapter()
        entry = self._ldif_entry({})

        result = adapter.ldif_entry_to_ldap3_attributes(entry)

        err = tests.u.Tests.fail(
            result,
            has=c.Tests.ENTRY_ADAPTER_NO_ATTRIBUTES_ERROR,
        )
        tests.u.Tests.that(
            err.lower(),
            contains=c.Tests.ENTRY_ADAPTER_NO_ATTRIBUTES_ERROR,
        )

    # ------------------------------------------------------------------
    # ldap3_to_ldif_entry() — ldap3 Entry -> LDIF entry
    # ------------------------------------------------------------------

    def test_ldap3_to_ldif_preserves_dn_and_attributes(self) -> None:
        """Verify ldap3 to ldif preserves dn and attributes."""
        adapter = adapters.FlextLdapEntryAdapter()
        source = self._Ldap3Entry(
            dn=c.Tests.ENTRY_DN_USER_EXAMPLE,
            attributes={"cn": [c.ContextScope.USER], "sn": ["Doe"]},
        )

        result = adapter.ldap3_to_ldif_entry(source)

        entry = tests.u.Tests.ok(result)
        dn = tests.tm.not_none(entry.dn)
        attributes = tests.tm.not_none(entry.attributes)
        tests.tm.that(dn.value, eq=c.Tests.ENTRY_DN_USER_EXAMPLE)
        tests.tm.that(
            attributes.attributes, eq={"cn": [c.ContextScope.USER], "sn": ["Doe"]}
        )

    def test_ldap3_to_ldif_tracks_base64_attributes_for_non_ascii(self) -> None:
        """Verify ldap3 to ldif tracks base64 attributes for non ascii."""
        adapter = adapters.FlextLdapEntryAdapter()
        source = self._Ldap3Entry(
            dn=c.Tests.ENTRY_DN_USER_EXAMPLE,
            attributes={"cn": ["naïve"]},
        )

        result = adapter.ldap3_to_ldif_entry(source)

        entry = tests.u.Tests.ok(result)
        metadata = tests.tm.not_none(entry.metadata)
        tests.tm.that(metadata.extensions["base64_encoded_attributes"], eq=["cn"])

    @staticmethod
    def _source_entry() -> TestsFlextLdapEntryAdapter._Ldap3Entry:
        """Return the canonical ldap3 source entry for conversion tests."""
        return TestsFlextLdapEntryAdapter._Ldap3Entry(
            dn=c.Tests.ENTRY_DN_USER_EXAMPLE,
            attributes={"cn": [c.ContextScope.USER]},
        )

    @pytest.mark.parametrize(
        "server_type",
        [c.Ldif.ServerTypes.RFC, c.Ldif.ServerTypes.OPENLDAP, c.Ldif.ServerTypes.OUD],
    )
    def test_ldap3_to_ldif_records_configured_server_type(
        self,
        server_type: str,
    ) -> None:
        """Verify ldap3 to ldif records configured server type."""
        adapter = adapters.FlextLdapEntryAdapter(server_type=server_type)
        source = self._source_entry()

        result = adapter.ldap3_to_ldif_entry(source)

        entry = tests.u.Tests.ok(result)
        metadata = tests.tm.not_none(entry.metadata)
        tests.tm.that(metadata.server_type, eq=server_type)

    def test_default_server_type_is_rfc(self) -> None:
        """Verify default server type is rfc."""
        adapter = adapters.FlextLdapEntryAdapter()
        source = self._source_entry()

        result = adapter.ldap3_to_ldif_entry(source)

        entry = tests.u.Tests.ok(result)
        metadata = tests.tm.not_none(entry.metadata)
        tests.tm.that(metadata.server_type, eq=c.Ldif.ServerTypes.RFC)

    def test_conversion_round_trip_preserves_attributes(self) -> None:
        """Verify conversion round trip preserves attributes."""
        adapter = adapters.FlextLdapEntryAdapter()
        original = {"cn": [c.ContextScope.USER], "sn": ["Doe"]}
        source = self._Ldap3Entry(
            dn=c.Tests.ENTRY_DN_USER_EXAMPLE,
            attributes=original,
        )

        ldif_entry = tests.u.Tests.ok(adapter.ldap3_to_ldif_entry(source))
        round_tripped = adapter.ldif_entry_to_ldap3_attributes(ldif_entry)

        converted = tests.u.Tests.ok(round_tripped)
        tests.u.Tests.that(converted, keys=list(original), kv=original)
