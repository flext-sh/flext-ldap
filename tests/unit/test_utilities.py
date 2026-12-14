"""Unit tests for flext_ldap.utilities.FlextLdapUtilities.

Behavioral contract tests: assert observable public return values,
r[T] outcomes, and raised model state via the public utility facade.

Architecture: Single class per module following FLEXT patterns.
Uses t, c, p, m, u, s for test support and e, r, p, d, x from flext-core.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

import pytest

import tests
from tests import c, t

if TYPE_CHECKING:
    from tests import p


pytestmark = pytest.mark.unit


def _entry(
    attributes: Mapping[str, Sequence[str]] | None,
    dn: str = c.Tests.ENTRY_DN_TEST_EXAMPLE,
) -> p.Ldif.Entry:
    """Build an LDIF entry on the given DN (canonical test DN by default).

    Returns:
        The resulting ``m.Ldif.Entry``.

    """
    return tests.m.Ldif.Entry(
        dn=tests.m.Ldif.DN(value=dn),
        attributes=(
            None
            if attributes is None
            else tests.m.Ldif.Attributes(
                attributes={key: list(values) for key, values in attributes.items()},
                attribute_metadata={},
            )
        ),
        domain_events=[],
    )


class TestsFlextLdapUtilitiesUnit:
    """TestsFlextLdapUtilitiesUnit test methods."""

    """Behavioral tests for the public FlextLdapUtilities facade.

    All test data comes from c.Ldap.Tests.* — zero inline constants.
    """

    @pytest.mark.parametrize("case", c.Tests.AttrToStrListCase)
    @staticmethod
    def test_attr_to_str_list_scenarios(
        case: c.Tests.AttrToStrListCase,
    ) -> None:
        """Verify attr to str list scenarios."""
        expected = c.Tests.ATTR_TO_STR_LIST_SCENARIOS[case]
        match case:
            case c.Tests.AttrToStrListCase.EMPTY:
                result = tests.u.Ldap.attr_to_str_list({})
            case c.Tests.AttrToStrListCase.BYTES:
                result = tests.u.Ldap.attr_to_str_list({"key": b"hello"})
            case c.Tests.AttrToStrListCase.LIST:
                result = tests.u.Ldap.attr_to_str_list({"cn": list(c.Tests.LIST_ABC)})
            case c.Tests.AttrToStrListCase.LIST_BYTES:
                list_bytes: Mapping[str, t.Ldap.Ldap3AttributeValue] = {
                    "key": [b"bytes", "str"],
                }
                result = tests.u.Ldap.attr_to_str_list(list_bytes)
            case c.Tests.AttrToStrListCase.INT:
                result = tests.u.Ldap.attr_to_str_list({"num": 42})
        normalized = {key: tuple(value) for key, value in result.items()}
        tests.u.Tests.that(normalized, eq=dict(expected))

    # --- build_conversion_metadata ---
    @staticmethod
    def test_build_conversion_metadata() -> None:
        """Verify build conversion metadata."""
        meta = tests.u.Ldap.build_conversion_metadata(
            ["removed_attr"],
            ["b64_attr"],
            {"cn": ["test"]},
            c.Tests.ENTRY_DN_TEST_EXAMPLE,
        )
        tests.tm.that(meta.source_dn, eq=c.Tests.ENTRY_DN_TEST_EXAMPLE)
        tests.tm.that(meta.removed_attributes, has="removed_attr")
        tests.tm.that(meta.base64_encoded_attributes, has="b64_attr")

    # --- compare_entries ---
    @staticmethod
    def test_compare_entries_success() -> None:
        """Verify compare entries produces changes for a non-RDN difference."""
        existing = _entry({"cn": [c.Tests.STRING_SIMPLE], "sn": ["old"]})
        new_entry = _entry({"cn": [c.Tests.STRING_SIMPLE], "sn": ["new"]})
        result = tests.u.Ldap.compare_entries(existing, new_entry)
        changes = tests.u.Tests.ok(result)
        tests.tm.that(changes, has="sn")

    @staticmethod
    def test_compare_entries_excludes_rdn_attribute_from_changes() -> None:
        """Verify the RDN attribute never appears in computed changes."""
        # Only the RDN attribute (cn of the canonical test DN) differs.
        existing = _entry({"cn": ["old"]})
        new_entry = _entry({"cn": ["new"]})
        result = tests.u.Ldap.compare_entries(existing, new_entry)
        changes = tests.u.Tests.ok(result)
        tests.tm.that(changes, lacks=c.Ldap.AttributeName.COMMON_NAME)
        tests.tm.that(changes, len=0)

    @staticmethod
    def test_compare_entries_excludes_rdn_attribute_when_existing_lacks_it() -> None:
        """Verify no REPLACE is computed for the RDN attribute missing server-side."""
        existing = _entry({"sn": ["old"]})
        new_entry = _entry({"cn": [c.Tests.STRING_SIMPLE], "sn": ["new"]})
        result = tests.u.Ldap.compare_entries(existing, new_entry)
        changes = tests.u.Tests.ok(result)
        tests.tm.that(changes, lacks=c.Ldap.AttributeName.COMMON_NAME)
        tests.tm.that(changes, has="sn")

    @staticmethod
    def test_compare_entries_excludes_rdn_attribute_from_delete_changes() -> None:
        """Verify no DELETE is computed for the RDN attribute absent from the target."""
        existing = _entry({"cn": [c.Tests.STRING_SIMPLE], "sn": ["old"]})
        new_entry = _entry({"sn": ["new"]})
        result = tests.u.Ldap.compare_entries(existing, new_entry)
        changes = tests.u.Tests.ok(result)
        tests.tm.that(changes, lacks=c.Ldap.AttributeName.COMMON_NAME)
        tests.tm.that(changes, has="sn")

    @staticmethod
    def test_compare_entries_identical_entries_have_no_changes() -> None:
        """Verify identical entries compare equal (empty change set)."""
        entry_data: Mapping[str, Sequence[str]] = {
            "cn": [c.Tests.STRING_SIMPLE],
            "sn": [c.ContextScope.USER],
        }
        result = tests.u.Ldap.compare_entries(_entry(entry_data), _entry(entry_data))
        changes = tests.u.Tests.ok(result)
        tests.tm.that(changes, len=0)

    @staticmethod
    def test_compare_entries_no_existing_attrs() -> None:
        """Verify compare entries no existing attrs."""
        existing = _entry(None)
        new_entry = _entry({"cn": ["new"]})
        result = tests.u.Ldap.compare_entries(existing, new_entry)
        tests.u.Tests.fail(result)

    @staticmethod
    def test_compare_entries_no_new_attrs() -> None:
        """Verify compare entries no new attrs."""
        existing = _entry({"cn": ["old"]})
        new_entry = _entry(None)
        result = tests.u.Ldap.compare_entries(existing, new_entry)
        tests.u.Tests.fail(result)

    # --- create_server ---
    @pytest.mark.parametrize(
        "case",
        [c.Tests.Ldap3ServerCase.PLAIN, c.Tests.Ldap3ServerCase.SSL],
    )
    @staticmethod
    def test_create_server_modes(case: c.Tests.Ldap3ServerCase) -> None:
        """Verify create server modes."""
        port, use_ssl, _use_tls = c.Tests.LDAP3_SERVER_SCENARIOS[case]
        server = tests.u.Ldap.create_server(c.LOCALHOST, port, use_ssl=use_ssl)
        tests.tm.that(server, none=False)

    # --- create_server_from_url ---
    @staticmethod
    def test_create_server_from_url() -> None:
        """Verify create server from url."""
        server = tests.u.Ldap.create_server_from_url(
            f"ldap://{c.LOCALHOST}:{c.Ldap.PORT}"
        )
        tests.tm.that(server, none=False)

    # --- create_bare_server ---
    @staticmethod
    def test_create_bare_server() -> None:
        """Verify create bare server."""
        server = tests.u.Ldap.create_bare_server(c.LOCALHOST)
        tests.tm.that(server, none=False)

    # --- create_connection ---
    @staticmethod
    def test_create_connection() -> None:
        """Verify create connection."""
        server = tests.u.Ldap.create_server(c.LOCALHOST, c.Ldap.PORT, use_ssl=False)
        conn = tests.u.Ldap.create_connection(
            server,
            user=c.Tests.BIND_ADMIN_DN,
            password=c.Tests.BIND_ADMIN_PASSWORD,
            auto_bind=False,
        )
        tests.tm.that(conn, none=False)


class TestsFlextLdapUtilitiesUnitDetect(TestsFlextLdapUtilitiesUnit):
    """TestsFlextLdapUtilitiesUnitDetect test methods."""

    # --- detect_from_extensions ---
    @staticmethod
    def test_detect_from_extensions_openldap() -> None:
        """Verify detect from extensions openldap."""
        result = tests.u.Ldap.detect_from_extensions(["openldap"], [])
        tests.tm.that(result.lower(), has="openldap")

    @staticmethod
    def test_detect_from_extensions_fallback_rfc() -> None:
        """Verify detect from extensions fallback rfc."""
        result = tests.u.Ldap.detect_from_extensions([], [])
        tests.tm.that(result, eq=c.Ldif.ServerTypes.RFC.value)

    @staticmethod
    def test_detect_from_extensions_ad() -> None:
        """Verify detect from extensions ad."""
        result = tests.u.Ldap.detect_from_extensions(
            ["microsoft"], ["dc=example,dc=com"]
        )
        tests.tm.that(result.lower(), has="ad")

    @staticmethod
    def test_detect_from_extensions_oid_from_context() -> None:
        """Verify detect from extensions oid from context."""
        result = tests.u.Ldap.detect_from_extensions([], ["dc=oracle,dc=example"])
        tests.tm.that(result, eq=c.Ldif.ServerTypes.OID.value)

    # --- detect_from_vendor ---
    @staticmethod
    def test_detect_from_vendor_none() -> None:
        """Verify detect from vendor none."""
        result = tests.u.Ldap.detect_from_vendor(None, None)
        tests.tm.that(result, none=True)

    @staticmethod
    def test_detect_from_vendor_empty() -> None:
        """Verify detect from vendor empty."""
        result = tests.u.Ldap.detect_from_vendor("", "")
        tests.tm.that(result, none=True)

    @staticmethod
    def test_detect_from_vendor_openldap() -> None:
        """Verify detect from vendor openldap."""
        result = tests.tm.not_none(tests.u.Ldap.detect_from_vendor("OpenLDAP", "2.6"))
        tests.tm.that(result.lower(), has="openldap")

    # --- detect_server_type (composed public contract) ---
    @staticmethod
    def test_detect_server_type_prefers_vendor_over_extensions() -> None:
        """Verify detect server type prefers vendor over extensions."""
        vendor_type = tests.u.Ldap.detect_from_vendor("OpenLDAP", "2.6")
        tests.tm.that(vendor_type, none=False)
        result = tests.u.Ldap.detect_server_type(
            vendor_name="OpenLDAP",
            vendor_version="2.6",
            naming_contexts=["dc=oracle,dc=example"],
            supported_extensions=[],
        )
        # Vendor metadata wins even though the context alone would infer OID.
        tests.u.Tests.that(result, eq=vendor_type)

    @staticmethod
    def test_detect_server_type_falls_back_to_extensions() -> None:
        """Verify detect server type falls back to extensions."""
        result = tests.u.Ldap.detect_server_type(
            vendor_name=None,
            vendor_version=None,
            naming_contexts=["dc=oracle,dc=example"],
            supported_extensions=[],
        )
        tests.u.Tests.that(result, eq=c.Ldif.ServerTypes.OID.value)

    @staticmethod
    def test_detect_server_type_defaults_to_rfc() -> None:
        """Verify detect server type defaults to rfc."""
        result = tests.u.Ldap.detect_server_type(
            vendor_name=None,
            vendor_version=None,
            naming_contexts=(),
            supported_extensions=(),
        )
        tests.u.Tests.that(result, eq=c.Ldif.ServerTypes.RFC.value)

    @staticmethod
    def test_dn_str_with_string() -> None:
        """Verify dn str with string."""
        result = tests.u.Ldap.dn_str(c.Tests.ENTRY_DN_TEST_EXAMPLE)
        tests.u.Tests.that(result, eq=c.Tests.ENTRY_DN_TEST_EXAMPLE)

    @staticmethod
    def test_dn_str_with_none() -> None:
        """Verify dn str with none."""
        result = tests.u.Ldap.dn_str(None)
        tests.u.Tests.that(result, eq=c.Ldap.UNKNOWN_CATEGORY)

    @staticmethod
    def test_dn_str_with_custom_default() -> None:
        """Verify dn str with custom default."""
        result = tests.u.Ldap.dn_str(None, default=c.Tests.STRING_DEFAULT_CUSTOM)
        tests.u.Tests.that(result, eq=c.Tests.STRING_DEFAULT_CUSTOM)

    # --- dn_str with DN and Entry objects ---
    @staticmethod
    def test_dn_str_with_dn_object() -> None:
        """Verify dn str with dn object."""
        dn = tests.m.Ldif.DN(value=c.Tests.ENTRY_DN_TEST_EXAMPLE)
        result = tests.u.Ldap.dn_str(dn)
        tests.u.Tests.that(result, eq=c.Tests.ENTRY_DN_TEST_EXAMPLE)

    @staticmethod
    def test_dn_str_with_dn_object_empty() -> None:
        """Verify dn str with dn object empty."""
        dn = tests.m.Ldif.DN(value="")
        result = tests.u.Ldap.dn_str(dn)
        tests.u.Tests.that(result, eq=c.Ldap.UNKNOWN_CATEGORY)

    @staticmethod
    def test_dn_str_with_entry() -> None:
        """Verify dn str with entry."""
        entry = _entry({})
        result = tests.u.Ldap.dn_str(entry)
        tests.u.Tests.that(result, eq=c.Tests.ENTRY_DN_TEST_EXAMPLE)

    # --- extract_entry_attributes ---
    @staticmethod
    def test_extract_entry_attributes_with_none_attrs() -> None:
        """Verify extract entry attributes with none attrs."""
        entry = _entry(None)
        result = tests.u.Ldap.extract_entry_attributes(entry)
        tests.u.Tests.that(dict(result), eq={})

    @staticmethod
    def test_extract_entry_attributes_with_attrs() -> None:
        """Verify extract entry attributes with attrs."""
        entry = _entry({"cn": ["test"]})
        result = tests.u.Ldap.extract_entry_attributes(entry)
        tests.tm.that(result, has="cn")


class TestsFlextLdapUtilitiesUnitFilter:
    """TestsFlextLdapUtilitiesUnitFilter test methods."""

    @staticmethod
    def test_filter_truthy() -> None:
        """Verify filter truthy."""
        result = tests.u.Ldap.filter_truthy(dict(c.Tests.FILTER_TRUTHY_INPUT))
        tests.u.Tests.that(result, is_=dict)
        tests.u.Tests.that(
            result,
            eq={
                key: value
                for key, value in c.Tests.FILTER_TRUTHY_INPUT.items()
                if value
            },
        )

    # --- find_existing_values ---
    @staticmethod
    def test_find_existing_values_found_case_insensitive() -> None:
        """Verify find existing values found case insensitive."""
        existing = {"cn": ["test"], "sn": [c.ContextScope.USER]}
        result = tests.tm.not_none(tests.u.Ldap.find_existing_values("CN", existing))
        tests.tm.that(list(result), eq=["test"])

    @staticmethod
    def test_find_existing_values_not_found() -> None:
        """Verify find existing values not found."""
        existing = {"cn": ["test"]}
        result = tests.u.Ldap.find_existing_values("mail", existing)
        tests.tm.that(result, none=True)

    # --- base64_encoded ---
    @staticmethod
    def test_is_base64_encoded_with_prefix() -> None:
        """Verify is base64 encoded with prefix."""
        result = tests.u.Ldap.base64_encoded(":: dGVzdA==")
        tests.tm.ok(result)

    @staticmethod
    def test_is_base64_encoded_high_ascii() -> None:
        """Verify is base64 encoded high ascii."""
        result = tests.u.Ldap.base64_encoded("test\x80value")
        tests.tm.ok(result)

    @staticmethod
    def test_is_base64_encoded_normal() -> None:
        """Verify is base64 encoded normal."""
        result = tests.u.Ldap.base64_encoded("normalvalue")
        tests.tm.fail(result)

    @staticmethod
    def test_ldap3_value_to_strings_from_none() -> None:
        """Verify ldap3 value to strings from none."""
        result = tests.u.Ldap.ldap3_value_to_strings(None)
        tests.u.Tests.that(result, eq=[])

    # --- ldap3_value_to_strings ---
    @pytest.mark.parametrize("case", c.Tests.LdapValueCase)
    @staticmethod
    def test_ldap3_value_to_strings_scenarios(
        case: c.Tests.LdapValueCase,
    ) -> None:
        """Verify ldap3 value to strings scenarios."""
        value, expected = c.Tests.LDAP3_VALUE_TO_STRINGS_SCENARIOS[case]
        result = tests.u.Ldap.ldap3_value_to_strings(value)
        tests.u.Tests.that(tuple(result), eq=expected)

    @staticmethod
    def test_map_str() -> None:
        """Verify map str."""
        result = tests.u.Ldap.map_str(list(c.Tests.LIST_ABC), case="upper")
        tests.u.Tests.that(result, eq=list(c.Tests.LIST_ABC_UPPER))

    # --- map_str with join ---
    @staticmethod
    def test_map_str_with_join() -> None:
        """Verify map str with join."""
        result = tests.u.Ldap.map_str(list(c.Tests.LIST_ABC), join=",")
        tests.u.Tests.that(result, eq="a,b,c")

    @staticmethod
    def test_map_str_with_case_and_join() -> None:
        """Verify map str with case and join."""
        result = tests.u.Ldap.map_str(list(c.Tests.LIST_ABC), case="upper", join=" ")
        tests.u.Tests.that(result, eq="A B C")

    @staticmethod
    def test_norm_str_lowercase() -> None:
        """Verify norm str lowercase."""
        result = tests.u.Ldap.norm_str(c.Tests.STRING_SIMPLE_UPPER, case="lower")
        tests.u.Tests.that(result, eq=c.Tests.STRING_SIMPLE)

    @staticmethod
    def test_norm_str_uppercase() -> None:
        """Verify norm str uppercase."""
        result = tests.u.Ldap.norm_str(c.Tests.STRING_SIMPLE, case="upper")
        tests.u.Tests.that(result, eq=c.Tests.STRING_SIMPLE_UPPER)

    @staticmethod
    def test_norm_join() -> None:
        """Verify norm join."""
        result = tests.u.Ldap.norm_join(list(c.Tests.NORM_JOIN_INPUT), case="lower")
        tests.u.Tests.that(result, eq=c.Tests.NORM_JOIN_EXPECTED)

    # --- norm_in with tuple ---
    @staticmethod
    def test_norm_in_with_tuple() -> None:
        """Verify norm in with tuple."""
        result = tests.u.Ldap.norm_in("A", ("a", "b", "c"), case="lower")
        tests.u.Tests.that(result, eq=True)

    @staticmethod
    def test_norm_in_with_list() -> None:
        """Verify norm in with list."""
        result = tests.u.Ldap.norm_in("X", ["a", "b", "c"], case="lower")
        tests.u.Tests.that(result, eq=False)

    # --- norm_str edge cases ---
    @staticmethod
    def test_norm_str_empty_string() -> None:
        """Verify norm str empty string."""
        result = tests.u.Ldap.norm_str(c.Tests.STRING_EMPTY)
        tests.u.Tests.that(result, eq=c.Tests.STRING_EMPTY)

    @staticmethod
    def test_norm_str_no_case() -> None:
        """Verify norm str no case."""
        result = tests.u.Ldap.norm_str(c.Tests.STRING_SIMPLE)
        tests.u.Tests.that(result, eq=c.Tests.STRING_SIMPLE)

    # --- normalize_value_set ---
    @staticmethod
    def test_normalize_value_set_preserves_exact_value_identity() -> None:
        """Case-sensitive values such as credentials keep their exact identity."""
        result = tests.u.Ldap.normalize_value_set(["Alice", "alice", ""])
        tests.tm.that(result, eq={"Alice", "alice", ""})


class TestsFlextLdapUtilitiesUnitProcess(TestsFlextLdapUtilitiesUnit):
    """TestsFlextLdapUtilitiesUnitProcess test methods."""

    # --- process_new_attributes ---
    @staticmethod
    def test_process_new_attributes_with_change() -> None:
        """Verify process new attributes with change."""
        changes, _processed = tests.u.Ldap.process_new_attributes(
            {"cn": ["newval"]},
            {"cn": ["oldval"]},
            frozenset(),
        )
        tests.tm.that(changes, has="cn")

    @staticmethod
    def test_process_new_attributes_no_change() -> None:
        """Verify process new attributes no change."""
        changes, _processed = tests.u.Ldap.process_new_attributes(
            {"cn": ["same"]},
            {"cn": ["same"]},
            frozenset(),
        )
        tests.tm.that(changes, lacks="cn")

    @staticmethod
    def test_process_new_attributes_value_comparison_is_exact() -> None:
        """A value differing only in case is a real change to replace."""
        changes, _processed = tests.u.Ldap.process_new_attributes(
            {c.Ldap.AttributeName.COMMON_NAME: [c.Tests.STRING_SIMPLE]},
            {c.Ldap.AttributeName.COMMON_NAME: [c.Tests.STRING_SIMPLE_UPPER]},
            frozenset(),
        )
        tests.tm.that(changes, has=c.Ldap.AttributeName.COMMON_NAME)

    @staticmethod
    def test_process_new_attributes_ignored() -> None:
        """Verify process new attributes ignored."""
        existing_attrs: Mapping[str, Sequence[str]] = {}
        changes, _processed = tests.u.Ldap.process_new_attributes(
            {"cn": ["val"]},
            existing_attrs,
            frozenset(["cn"]),
        )
        tests.tm.that(changes, lacks="cn")

    # --- process_deleted_attributes ---
    @staticmethod
    def test_process_deleted_attributes() -> None:
        """Verify process deleted attributes."""
        existing_attrs = {"cn": ["test"], "sn": [c.ContextScope.USER]}
        changes = tests.u.Ldap.process_deleted_attributes(
            existing_attrs, frozenset(), {"cn"}
        )
        tests.tm.that(changes, has="sn")
        tests.tm.that(changes, lacks="cn")

    @staticmethod
    def test_rdn_attribute_names_multivalued_rdn() -> None:
        """Verify rdn_attribute_names covers every attribute of a multi-valued RDN."""
        entry = _entry({}, dn="cn=user+ou=eng,dc=example,dc=com")
        names = tests.u.Tests.ok(tests.u.Ldap.rdn_attribute_names(entry))
        tests.tm.that(names, has="cn")
        tests.tm.that(names, has="ou")

    @staticmethod
    def test_rdn_attribute_names_without_dn_fails() -> None:
        """Verify rdn_attribute_names fails for an entry without DN."""
        entry = tests.m.Ldif.Entry(dn=None, attributes=None, domain_events=[])
        tests.u.Tests.fail(tests.u.Ldap.rdn_attribute_names(entry))

    # --- search_entry_to_ldif_entry ---
    @staticmethod
    def test_search_entry_to_ldif_entry_success() -> None:
        """Verify search entry to ldif entry success."""
        entry = {"dn": c.Tests.ENTRY_DN_TEST_EXAMPLE, "cn": ["test"]}
        result = tests.u.Ldap.search_entry_to_ldif_entry(entry)
        converted = tests.u.Tests.ok(result)
        dn = tests.tm.not_none(converted.dn)
        tests.u.Tests.that(dn.value, eq=c.Tests.ENTRY_DN_TEST_EXAMPLE)

    @staticmethod
    def test_search_entry_to_ldif_entry_missing_dn() -> None:
        """Verify search entry to ldif entry missing dn."""
        entry = {"cn": ["test"]}
        result = tests.u.Ldap.search_entry_to_ldif_entry(entry)
        tests.u.Tests.fail(result)

    @staticmethod
    def test_to_str_simple() -> None:
        """Verify to str simple."""
        result = tests.u.to_str(c.Tests.STRING_SIMPLE)
        tests.u.Tests.that(result, eq=c.Tests.STRING_SIMPLE)

    # --- track_conversion_differences ---
    @staticmethod
    def test_track_conversion_differences_no_changes() -> None:
        """Verify track conversion differences no changes."""
        meta = tests.m.Ldap.ConversionMetadata(source_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE)
        result = tests.u.Ldap.track_conversion_differences(
            meta,
            original_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE,
            converted_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE,
            original_attrs_dict={"cn": ["test"]},
            converted_attrs_dict={"cn": ["test"]},
        )
        tests.tm.fail(result.dn_changed)
        tests.tm.that(result.attribute_changes, lacks="cn")

    @staticmethod
    def test_track_conversion_differences_dn_change() -> None:
        """Verify track conversion differences dn change."""
        meta = tests.m.Ldap.ConversionMetadata(source_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE)
        result = tests.u.Ldap.track_conversion_differences(
            meta,
            original_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE,
            converted_dn=c.Tests.ENTRY_DN_USER_EXAMPLE,
            original_attrs_dict={"cn": ["test"]},
            converted_attrs_dict={"cn": ["test"]},
        )
        tests.tm.ok(result.dn_changed)

    @staticmethod
    def test_track_conversion_differences_attr_change() -> None:
        """Verify track conversion differences attr change."""
        meta = tests.m.Ldap.ConversionMetadata(source_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE)
        result = tests.u.Ldap.track_conversion_differences(
            meta,
            original_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE,
            converted_dn=c.Tests.ENTRY_DN_TEST_EXAMPLE,
            original_attrs_dict={"cn": ["old"]},
            converted_attrs_dict={"cn": ["new"]},
        )
        tests.tm.that(result.attribute_changes, has="cn")


class TestsFlextLdapUtilitiesUnitWhen:
    """TestsFlextLdapUtilitiesUnitWhen test methods."""

    # --- when_safe ---
    @staticmethod
    def test_when_safe_condition_true() -> None:
        """Verify when safe condition true."""
        result = tests.u.Ldap.when_safe(
            condition=True,
            then_value=c.ParserBooleanToken.YES,
            else_value=c.ParserBooleanToken.NO,
        )
        tests.u.Tests.that(result, eq=c.ParserBooleanToken.YES)

    @staticmethod
    def test_when_safe_condition_false() -> None:
        """Verify when safe condition false."""
        result = tests.u.Ldap.when_safe(
            condition=False,
            then_value=c.ParserBooleanToken.YES,
            else_value=c.ParserBooleanToken.NO,
        )
        tests.u.Tests.that(result, eq=c.ParserBooleanToken.NO)

    @staticmethod
    def test_when_safe_safe_then_true_with_none() -> None:
        """Verify when safe safe then true with none."""
        result = tests.u.Ldap.when_safe(
            condition=True,
            then_value=None,
            else_value="fallback",
            safe_then=True,
        )
        tests.u.Tests.that(result, eq="fallback")

    @staticmethod
    def test_when_safe_safe_then_true_non_none() -> None:
        """Verify when safe safe then true non none."""
        result = tests.u.Ldap.when_safe(
            condition=True,
            then_value="value",
            else_value="fallback",
            safe_then=True,
        )
        tests.u.Tests.that(result, eq="value")
