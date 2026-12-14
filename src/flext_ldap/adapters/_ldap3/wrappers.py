"""LDAP3 adapter — type-safe wrappers for ldap3 Connection methods.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

from ldap3 import NO_ATTRIBUTES, Server, get_config_parameter

import flext_ldap
from flext_ldap import c

if TYPE_CHECKING:
    from collections.abc import MutableSequence, Sequence

    from flext_ldap import p, t


class FlextLdapLdap3Wrappers:
    """Type-safe static wrappers for untyped ldap3 Connection methods."""

    @staticmethod
    def value_to_str_list(
        value: t.Ldap.Ldap3EntryValue | t.JsonValue | Sequence[str],
    ) -> MutableSequence[str]:
        """Convert an ldap3 attribute payload through the canonical utility.

        Returns:
            The resulting ``MutableSequence[str]``.

        """
        return list(flext_ldap.u.Ldap.ldap3_value_to_strings(value))

    @staticmethod
    def _ldap3_method(
        connection: p.Ldap.Ldap3Connection,
        method_name: str,
    ) -> Callable[..., int]:
        """Get a typed callable for an untyped ldap3 Connection method.

        ldap3 library methods return Unknown types which cause pyright errors.
        On the ASYNC strategy a request method returns its message id, and
        bind/unbind return their bool status.

        Returns:
            The resulting ``Callable[..., int]``.

        """
        method: Callable[..., int] = getattr(connection, method_name)
        return method

    @staticmethod
    def response(
        connection: p.Ldap.Ldap3Connection,
        message_id: int,
    ) -> tuple[Sequence[t.Ldap.Ldap3SearchResponse], t.JsonMapping]:
        """Await one outstanding request within the configured response timeout.

        Returns:
            The native response records and the LDAP result of ``message_id``.

        """
        return connection.get_response(message_id)

    @staticmethod
    def add(
        connection: p.Ldap.Ldap3Connection,
        dn: str,
        object_class: Sequence[str] | str | None,
        attributes: Mapping[str, Sequence[str]],
    ) -> int:
        """Type-safe wrapper for untyped ldap3 Connection.add().

        Attribute values are forwarded verbatim: ldap3 accepts sequence
        values natively and the directory server enforces each attribute's
        single-valued syntax. Collapsing sequences to their first element
        silently dropped entry data — an ``objectClass`` chain of
        ``["top", "inetOrgPerson", "person"]`` reached the wire as
        ``"top"`` and the add failed server-side schema validation with
        ``objectClassViolation``.

        Returns:
            The message id of the sent request.

        """
        add_fn = FlextLdapLdap3Wrappers._ldap3_method(connection, "add")
        return add_fn(dn, object_class, dict(attributes))

    @staticmethod
    def delete(connection: p.Ldap.Ldap3Connection, dn: str) -> int:
        """Type-safe wrapper for untyped ldap3 Connection.delete().

        Returns:
            The message id of the sent request.

        """
        delete_fn = FlextLdapLdap3Wrappers._ldap3_method(connection, "delete")
        return delete_fn(dn)

    @staticmethod
    def bound(connection: p.Ldap.Ldap3Connection) -> bool:
        """Safely read ldap3 bound state from dynamic connection objects.

        Returns:
            The resulting ``bool``.

        """
        bound_state: bool = getattr(connection, "bound", False)
        return bound_state

    @staticmethod
    def bind(connection: p.Ldap.Ldap3Connection) -> bool:
        """Bind only after the adapter owns the connection for cleanup.

        Returns:
            The resulting ``bool``.

        """
        bind_fn = FlextLdapLdap3Wrappers._ldap3_method(connection, "bind")
        return bool(bind_fn())

    @staticmethod
    def modify(
        connection: p.Ldap.Ldap3Connection,
        dn: str,
        changes: t.Ldap.OperationChanges,
    ) -> int:
        """Type-safe wrapper for untyped ldap3 Connection.modify().

        Returns:
            The message id of the sent request.

        """
        modify_fn = FlextLdapLdap3Wrappers._ldap3_method(connection, "modify")
        return modify_fn(dn, changes)

    @staticmethod
    def defined_attributes(
        connection: p.Ldap.Ldap3Connection,
        attributes: Sequence[str],
    ) -> list[str]:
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
    def search(connection: p.Ldap.Ldap3Connection, params: p.Ldap.SearchParams) -> int:
        """Send one ldap3 search without awaiting its response.

        Returns:
            The message id of the sent request.

        """
        scope_map: Mapping[int, c.Ldap.Ldap3SearchScope] = {
            c.Ldap.SearchScopeValue.BASE: c.Ldap.Ldap3SearchScope.BASE,
            c.Ldap.SearchScopeValue.LEVEL: c.Ldap.Ldap3SearchScope.LEVEL,
            c.Ldap.SearchScopeValue.SUBTREE: c.Ldap.Ldap3SearchScope.SUBTREE,
        }
        search_fn = FlextLdapLdap3Wrappers._ldap3_method(connection, "search")
        return search_fn(
            search_base=params.base_dn,
            search_filter=params.filter_str,
            search_scope=scope_map[params.ldap_scope],
            attributes=FlextLdapLdap3Wrappers.defined_attributes(
                connection, params.search_attributes
            ),
            size_limit=params.size_limit,
            time_limit=params.time_limit,
            controls=params.controls,
        )

    @staticmethod
    def start_tls(connection: p.Ldap.Ldap3Connection) -> bool:
        """Safely invoke STARTTLS from dynamic ldap3 connection objects.

        Returns:
            The resulting ``bool``.

        Raises:
            AttributeError: If start_tls method not available on connection object.

        """
        start_tls_fn = getattr(connection, "start_tls", None)
        if start_tls_fn is None:
            msg = "start_tls method not available on connection object"
            raise AttributeError(msg)
        result: bool = start_tls_fn()
        return result

    @staticmethod
    def unbind(connection: p.Ldap.Ldap3Connection) -> bool:
        """Type-safe wrapper for untyped ldap3 p.Ldap.Ldap3Connection.unbind().

        Returns:
            The resulting ``bool``.

        """
        unbind_fn = FlextLdapLdap3Wrappers._ldap3_method(connection, "unbind")
        return bool(unbind_fn())


__all__: list[str] = ["FlextLdapLdap3Wrappers"]
