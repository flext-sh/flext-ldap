"""Read the server schema that ldap3 loads at bind.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_ldif import r
from ldap3 import NO_ATTRIBUTES, Server, get_config_parameter

if TYPE_CHECKING:
    from collections.abc import Sequence

    from flext_ldap import p


class FlextLdapUtilitiesServerSchema:
    """Answer schema questions from the metadata of a live connection."""

    @staticmethod
    def defined_attributes(
        connection: p.Ldap.Ldap3Connection,
        attributes: Sequence[str],
    ) -> Sequence[str]:
        """Keep the selected attributes the loaded server schema defines.

        A server ignores an attribute description it does not recognize (RFC
        4511 §4.5.1.8), so dropping it leaves the answer unchanged. ldap3
        refuses such a selection on the client once the schema is loaded,
        which fails the comparison of a directory with entries of a newer
        schema. Selectors ldap3 itself exempts (``*``, ``+``, ``1.1``) and a
        selection without a loaded schema pass untouched; a selection left
        empty selects no attribute.

        Returns:
            The attribute selection to send.

        """
        server = connection.server
        if not isinstance(server, Server) or server.schema is None:
            return list(attributes)
        known = server.schema.attribute_types
        if not known:
            return list(attributes)
        exempt = {
            str(item).lower()
            for item in get_config_parameter("ATTRIBUTES_EXCLUDED_FROM_CHECK")
        }
        kept = [
            item
            for item in attributes
            if item.lower() in exempt or item.partition(";")[0] in known
        ]
        return kept or [NO_ATTRIBUTES] if attributes else kept

    @staticmethod
    def user_attribute(
        connection: p.Ldap.Ldap3Connection, attribute: str
    ) -> p.Result[bool]:
        """Read RFC 4512 USAGE from the SDK schema already loaded at bind.

        Returns:
            Whether this attribute is returned by `*`, or the missing fact.

        """
        server = connection.server
        if not isinstance(server, Server) or server.schema is None:
            return r[bool].fail("Native LDAP schema metadata is unavailable")
        definition = server.schema.attribute_types.get(attribute.split(";", 1)[0])
        if definition is None:
            return r[bool].fail(
                f"Native schema has no attribute definition: {attribute}"
            )
        usage = definition.usage
        if usage is None or usage == "USER_APPLICATION":
            return r[bool].ok(value=True)
        if usage in {"DIRECTORY_OPERATION", "DISTRIBUTED_OPERATION", "DSA_OPERATION"}:
            return r[bool].ok(value=False)
        return r[bool].fail(f"Unknown native attribute USAGE: {usage}")


__all__: list[str] = ["FlextLdapUtilitiesServerSchema"]
