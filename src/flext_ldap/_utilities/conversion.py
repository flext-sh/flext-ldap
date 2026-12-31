"""LDAP conversion utility methods.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping, MutableSequence, Sequence
from typing import TYPE_CHECKING

from flext_ldif import r

import flext_ldap

if TYPE_CHECKING:
    # Annotation-only reverse import: keeps the lazy p resolution cycle-free.

    from flext_ldap import p

from flext_ldap._utilities import FlextLdapUtilitiesNormalization

if TYPE_CHECKING:
    from collections.abc import Mapping

    from flext_ldap import t


class FlextLdapUtilitiesConversion(FlextLdapUtilitiesNormalization):
    """LDAP conversion metadata and entry conversion helpers."""

    @staticmethod
    def build_conversion_metadata(
        removed_attrs: Sequence[str],
        base64_attrs: Sequence[str],
        original_attrs_dict: Mapping[str, t.JsonValue | t.Ldap.Ldap3AttributeValue],
        original_dn: str,
    ) -> p.Ldap.ConversionMetadata:
        """Create canonical conversion metadata for LDAP entry adaptation.

        Returns:
            The resulting ``m.Ldap.ConversionMetadata``.

        """
        return flext_ldap.m.Ldap.ConversionMetadata(
            source_attributes=list(dict(original_attrs_dict).keys()),
            source_dn=original_dn,
            removed_attributes=list(removed_attrs),
            base64_encoded_attributes=list(set(base64_attrs)),
        )

    @classmethod
    def search_entry_to_ldif_entry(
        cls,
        entry: Mapping[str, t.Ldap.Ldap3AttributeValue | t.JsonValue],
    ) -> p.Result[p.Ldif.Entry]:
        """Convert LDAP search-result mappings into canonical LDIF entries.

        Returns:
            The resulting ``p.Result[p.Ldif.Entry]``.

        """
        raw_entry = dict(entry)
        dn_raw = raw_entry.get("dn")
        dn_values = cls.ldap3_value_to_strings(dn_raw)
        if not dn_values:
            return r[flext_ldap.m.Ldif.Entry].fail("Search entry missing DN")
        dn_value = dn_values[0]
        attributes: MutableMapping[str, MutableSequence[str] | str] = {
            key: list(cls.ldap3_value_to_strings(value))
            for key, value in raw_entry.items()
            if key != "dn"
        }
        return flext_ldap.m.Ldif.Entry.create(dn=dn_value, attributes=attributes)

    @classmethod
    def track_conversion_differences(
        cls,
        conversion_metadata: p.Ldap.ConversionMetadata,
        *,
        original_dn: str,
        converted_dn: str,
        original_attrs_dict: t.Ldap.Ldap3AttributeDict,
        converted_attrs_dict: Mapping[str, Sequence[str]],
    ) -> p.Ldap.ConversionMetadata:
        """Record DN and attribute changes observed during entry conversion.

        Returns:
            The resulting ``m.Ldap.ConversionMetadata``.

        """
        updates: MutableMapping[str, bool | str | Sequence[str]] = {}
        if converted_dn != original_dn:
            updates["dn_changed"] = True
            updates["converted_dn"] = converted_dn
        changed_attrs = [
            attr_name
            for attr_name, original_values in original_attrs_dict.items()
            if ", ".join(cls.normalize_original_attr_value(original_values))
            != ", ".join(
                value for value in converted_attrs_dict.get(attr_name, []) if value
            )
        ]
        if changed_attrs:
            updates["attribute_changes"] = changed_attrs
        if not updates:
            return conversion_metadata
        updated: p.Ldap.ConversionMetadata = conversion_metadata.model_copy(
            update=updates,
        )
        return updated

    # NOTE (multi-agent): mro-wgwh.2 — entry attribute/category behavior moved here
    # from m.Ldap.SearchResult (models facet is declaration-only);
    # resolve_entry_category
    # composes the two extractions, killing the duplicated objectClass logic.
    @staticmethod
    def extract_attrs_dict_from_entry(
        entry: p.Ldif.Entry,
    ) -> t.MutableStrSequenceMapping:
        """Extract the plain attributes mapping from an LDIF entry.

        Returns:
            The resulting ``t.MutableStrSequenceMapping``.

        """
        attributes = entry.attributes
        if attributes is None:
            return {}
        return attributes.attributes

    @staticmethod
    def extract_objectclass_category(attrs: t.AttributeMapping) -> str:
        """Extract the lowercase objectclass category from an attribute mapping.

        Returns:
            The resulting ``str``.

        """
        unknown: str = flext_ldap.c.Ldap.UNKNOWN_CATEGORY
        if not attrs:
            return unknown
        oc_list = attrs.get("objectClass", attrs.get("objectclass", []))
        if isinstance(oc_list, list) and oc_list:
            first_oc: str = oc_list[0]
            return first_oc.lower()
        return unknown

    @classmethod
    def resolve_entry_category(cls, entry: p.Ldif.Entry) -> str:
        """Get the category (first objectclass, lowercased) of an LDIF entry.

        Returns:
            The resulting ``str``.

        """
        return cls.extract_objectclass_category(
            cls.extract_attrs_dict_from_entry(entry),
        )

    @classmethod
    def group_entries_by_objectclass(
        cls,
        entries: Sequence[p.Ldif.Entry],
    ) -> p.Ldif.FlexibleCategories:
        """Group LDIF entries by their objectclass category.

        Returns:
            The resulting ``m.Ldif.FlexibleCategories``.

        """
        result = flext_ldap.m.Ldif.FlexibleCategories()
        for entry in entries:
            result.add_entries(cls.resolve_entry_category(entry), [entry])
        return result


__all__: list[str] = ["FlextLdapUtilitiesConversion"]
