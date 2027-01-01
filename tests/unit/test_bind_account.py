"""Behavioral tests for the typed account bind of the LDAP connection facade.

``ldap.bind_account`` is exercised against a real loopback TCP peer speaking the
LDAP wire protocol (BER bytes of a BindResponse), so the observable contract is
proven through the public API only: the answer as data, typed failures that
preserve the native cause, and a bind that reads nothing else from the server.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

import flext_infra
import pytest

import tests

if TYPE_CHECKING:
    from tests import p


pytestmark = [pytest.mark.unit]


class TestsFlextLdapBindAccount:
    """Account bind contract, asserted through the public facade only."""

    @staticmethod
    @contextmanager
    def _peer(
        *,
        reply: bytes | None,
        close_on_accept: bool = False,
        search_replies: Sequence[bytes] = (),
    ) -> Generator[tuple[int, Sequence[bytes]]]:
        """Serve one loopback connection and record what the client sent.

        Every complete request message is parsed from the stream; the first
        bind request is answered with ``reply`` carrying the request's own
        message id, exactly as a real server echoes it. Partially received
        messages are never answered.

        Yields:
            The listening port and the byte chunks received from the client.

        """
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((tests.c.Tests.BIND_PEER_HOST, 0))
        listener.listen(1)
        received: list[bytes] = []

        def serve() -> None:
            connection, _ = listener.accept()
            with connection:
                if close_on_accept:
                    return
                buffer = b""
                answered = False
                while chunk := connection.recv(tests.c.Tests.BIND_PEER_RECV_BYTES):
                    received.append(chunk)
                    buffer += chunk
                    while (
                        message := TestsFlextLdapBindAccount._take_message(buffer)
                    ) is not None:
                        buffer = buffer[len(message) :]
                        operation = message[
                            TestsFlextLdapBindAccount._operation_offset(message)
                        ]
                        is_bind = operation == tests.c.Tests.BIND_REQUEST_TAG
                        if operation == tests.c.Tests.SEARCH_REQUEST_TAG:
                            for search_reply in search_replies:
                                connection.sendall(
                                    TestsFlextLdapBindAccount._with_message_id(
                                        search_reply,
                                        TestsFlextLdapBindAccount._message_id(message),
                                    ),
                                )
                        if reply is not None and is_bind and not answered:
                            answered = True
                            connection.sendall(
                                TestsFlextLdapBindAccount._with_message_id(
                                    reply,
                                    TestsFlextLdapBindAccount._message_id(message),
                                ),
                            )

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield listener.getsockname()[1], received
        finally:
            listener.close()
            worker.join(timeout=tests.c.Tests.BIND_PEER_JOIN_SECONDS)

    @staticmethod
    def _config(port: int) -> p.Ldap.ConnectionConfig:
        """Build the account bind configuration for the loopback peer.

        Returns:
            The resulting ``m.Ldap.ConnectionConfig``.

        """
        return tests.m.Ldap.ConnectionConfig(
            host=tests.c.Tests.BIND_PEER_HOST,
            port=port,
            bind_dn=tests.c.Tests.BIND_USER_DN,
            bind_password=tests.c.Tests.BIND_USER_PASSWORD,
            timeout=tests.c.Tests.BIND_PEER_TIMEOUT_SECONDS,
        )

    @staticmethod
    def _header_size(message: bytes) -> int:
        """Return the size of a BER message's sequence header.

        Returns:
            The header length in bytes (short or long length form).

        """
        length_byte = message[1]
        if length_byte < tests.c.Tests.BER_SHORT_FORM_LIMIT:
            return tests.c.Tests.BER_SEQUENCE_HEADER_BYTES
        return tests.c.Tests.BER_SEQUENCE_HEADER_BYTES + (length_byte & 0x7F)

    @staticmethod
    def _take_message(buffer: bytes) -> bytes | None:
        """Pop one complete BER message from ``buffer``.

        Returns:
            The complete message, or ``None`` while it is still incomplete.

        """
        if len(buffer) < tests.c.Tests.BER_SEQUENCE_HEADER_BYTES:
            return None
        length_byte = buffer[1]
        if length_byte < tests.c.Tests.BER_SHORT_FORM_LIMIT:
            header, length = tests.c.Tests.BER_SEQUENCE_HEADER_BYTES, length_byte
        else:
            width = length_byte & 0x7F
            header = tests.c.Tests.BER_SEQUENCE_HEADER_BYTES + width
            if len(buffer) < header:
                return None
            length = int.from_bytes(buffer[2 : 2 + width], "big")
        if len(buffer) < header + length:
            return None
        return buffer[: header + length]

    @staticmethod
    def _message_id(message: bytes) -> int:
        """Return the message id carried by a complete LDAP message.

        Returns:
            The integer message id.

        """
        offset = TestsFlextLdapBindAccount._header_size(message)
        return message[offset + 2]

    @staticmethod
    def _operation_offset(message: bytes) -> int:
        """Return the offset of the protocol operation tag in a message.

        Returns:
            The index of the operation tag byte.

        """
        return TestsFlextLdapBindAccount._header_size(message) + 3

    @staticmethod
    def _with_message_id(response: bytes, message_id: int) -> bytes:
        """Return ``response`` carrying ``message_id``.

        Returns:
            The response bytes with the echoed message id.

        """
        offset = TestsFlextLdapBindAccount._header_size(response) + 2
        return response[:offset] + bytes([message_id]) + response[offset + 1 :]

    @staticmethod
    def _messages(stream: bytes) -> list[bytes]:
        """Split a BER stream of LDAP messages (short or long length form).

        Returns:
            One byte string per top-level LDAP message.

        """
        messages: list[bytes] = []
        while (message := TestsFlextLdapBindAccount._take_message(stream)) is not None:
            messages.append(message)
            stream = stream[len(message) :]
        return messages

    def test_accepted_bind_is_data(self) -> None:
        """An accepted bind returns code 0 and its description as an answer."""
        with self._peer(reply=tests.c.Tests.BIND_RESPONSE_SUCCESS) as (port, _):
            answer = tests.ldap.bind_account(self._config(port)).value

        tests.u.Tests.that(answer.accepted, eq=True)
        tests.u.Tests.that(answer.code, eq=0)
        tests.u.Tests.that(
            answer.description, eq=tests.c.Tests.BIND_DESCRIPTION_SUCCESS
        )
        tests.u.Tests.that(answer.dn, eq=tests.c.Tests.BIND_USER_DN)

    def test_refused_bind_is_data_not_failure(self) -> None:
        """A refusal keeps its LDAP code and description as a successful answer."""
        with self._peer(reply=tests.c.Tests.BIND_RESPONSE_INVALID_CREDENTIALS) as (
            port,
            _,
        ):
            result = tests.ldap.bind_account(self._config(port))

        tests.u.Tests.that(result.success, eq=True)
        tests.u.Tests.that(result.value.accepted, eq=False)
        tests.u.Tests.that(
            result.value.code, eq=tests.c.Tests.BIND_CODE_INVALID_CREDENTIALS
        )
        tests.u.Tests.that(
            result.value.description,
            eq=tests.c.Tests.BIND_DESCRIPTION_INVALID_CREDENTIALS,
        )

    def test_read_self_reports_a_readable_own_entry(self) -> None:
        """An asked own-entry read that returns the entry is reported."""
        with self._peer(
            reply=tests.c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=(
                tests.c.Tests.SEARCH_RESPONSE_ENTRY,
                tests.c.Tests.SEARCH_RESPONSE_DONE,
            ),
        ) as (port, _):
            answer = tests.ldap.bind_account(self._config(port), read_self=True).value

        tests.u.Tests.that(answer.accepted, eq=True)
        tests.u.Tests.that(answer.self_readable, eq=True)
        tests.u.Tests.that(answer.self_read_error, none=True)

    def test_read_self_cut_keeps_the_accepted_bind(self) -> None:
        """A silent own-entry read is reported; the bind stays accepted."""
        with self._peer(reply=tests.c.Tests.BIND_RESPONSE_SUCCESS) as (port, _):
            answer = tests.ldap.bind_account(self._config(port), read_self=True).value

        tests.u.Tests.that(answer.accepted, eq=True)
        tests.u.Tests.that(answer.self_readable, none=True)
        tests.u.Tests.that(answer.self_read_error, none=False)

    @pytest.mark.parametrize(
        ("done", "code"),
        [
            (tests.c.Tests.SEARCH_RESPONSE_BUSY, "51"),
            (tests.c.Tests.SEARCH_RESPONSE_REFERRAL, "10"),
        ],
    )
    def test_read_self_without_a_verdict_names_the_code(
        self, done: bytes, code: str
    ) -> None:
        """A read the server did not perform gives no verdict and follows nothing."""
        with self._peer(
            reply=tests.c.Tests.BIND_RESPONSE_SUCCESS, search_replies=(done,)
        ) as (port, _):
            answer = tests.ldap.bind_account(self._config(port), read_self=True).value

        tests.u.Tests.that(answer.self_readable, none=True)
        tests.u.Tests.that(str(answer.self_read_error).startswith(code), eq=True)

    def test_lookup_dn_failed_search_fails_even_with_an_entry(self) -> None:
        """A partial answer of a failed search is not a match."""
        with self._peer(
            reply=tests.c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=(
                tests.c.Tests.SEARCH_RESPONSE_ENTRY,
                tests.c.Tests.SEARCH_RESPONSE_BUSY,
            ),
        ) as (port, received):
            result = tests.ldap.lookup_dn(
                self._config(port),
                base_dn="dc=example,dc=com",
                attribute="uid",
                value="a*)",
            )

        tests.u.Tests.that(result.failure, eq=True)
        sent = b"".join(received)
        tests.u.Tests.that(tests.c.Tests.BIND_USER_PASSWORD.encode() in sent, eq=False)

    def test_lookup_dn_returns_the_found_dn(self) -> None:
        """An anonymous lookup returns the DNs the server answered."""
        with self._peer(
            reply=tests.c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=(
                tests.c.Tests.SEARCH_RESPONSE_ENTRY,
                tests.c.Tests.SEARCH_RESPONSE_DONE,
            ),
        ) as (port, _):
            found = tests.ldap.lookup_dn(
                self._config(port),
                base_dn="dc=example,dc=com",
                attribute="uid",
                value="a",
            ).value

        tests.u.Tests.that(list(found), eq=[tests.c.Tests.SEARCH_FOUND_DN])

    def test_lookup_dn_refused_anonymous_bind_fails(self) -> None:
        """A refused anonymous bind is a failure naming the LDAP code."""
        with self._peer(reply=tests.c.Tests.BIND_RESPONSE_INVALID_CREDENTIALS) as (
            port,
            _,
        ):
            result = tests.ldap.lookup_dn(
                self._config(port),
                base_dn="dc=example,dc=com",
                attribute="uid",
                value="a",
            )

        tests.u.Tests.that(result.failure, eq=True)
        tests.u.Tests.that(
            str(tests.c.Tests.BIND_CODE_INVALID_CREDENTIALS) in str(result.error),
            eq=True,
        )

    def test_peer_disconnect_is_typed_with_native_cause(self) -> None:
        """A peer that drops before any LDAP response fails as typed error."""
        with self._peer(reply=None, close_on_accept=True) as (port, _):
            result = tests.ldap.bind_account(self._config(port))

        tests.u.Tests.that(result.failure, eq=True)
        failure = tests.u.Tests.not_none(result.exception)
        tests.u.Tests.that(isinstance(failure, tests.e.FlextConnectionError), eq=True)
        tests.u.Tests.that(
            isinstance(failure.__cause__, tests.u.Ldap.connection_failures()), eq=True
        )

    def test_timeout_is_typed_with_native_cause(self) -> None:
        """A peer that never answers fails as a typed timeout with the native cause."""
        with self._peer(reply=None) as (port, _):
            result = tests.ldap.bind_account(self._config(port))

        tests.u.Tests.that(result.failure, eq=True)
        failure = tests.u.Tests.not_none(result.exception)
        tests.u.Tests.that(isinstance(failure, tests.e.FlextTimeoutError), eq=True)
        tests.u.Tests.that(
            isinstance(failure.__cause__, tests.u.Ldap.timeout_failures()), eq=True
        )

    def test_bind_sends_only_the_bind_and_the_unbind(self) -> None:
        """No server detection: the peer sees one bind request, then the unbind."""
        with self._peer(reply=tests.c.Tests.BIND_RESPONSE_SUCCESS) as (port, received):
            _ = tests.ldap.bind_account(self._config(port)).value

        messages = self._messages(b"".join(received))
        tests.u.Tests.that(len(messages), eq=2)
        tests.u.Tests.that(
            messages[0][tests.c.Tests.BER_MESSAGE_ID_BYTES + 2],
            eq=tests.c.Tests.BIND_REQUEST_TAG,
        )
        tests.u.Tests.that(
            messages[1][tests.c.Tests.BER_MESSAGE_ID_BYTES + 2],
            eq=tests.c.Tests.BIND_UNBIND_REQUEST_TAG,
        )

    @staticmethod
    def test_missing_credentials_fail_before_any_connection() -> None:
        """An account bind without bind_dn and bind_password is refused locally."""
        for config in (
            tests.m.Ldap.ConnectionConfig(),
            tests.m.Ldap.ConnectionConfig(
                bind_dn=tests.c.Tests.BIND_USER_DN, bind_password=""
            ),
            tests.m.Ldap.ConnectionConfig(
                bind_dn="",
                bind_password=tests.c.Tests.BIND_USER_PASSWORD,
            ),
        ):
            tests.u.Tests.that(tests.ldap.bind_account(config).failure, eq=True)

    @staticmethod
    def test_in_memory_ca_reaches_the_tls_policy() -> None:
        """The PEM CA text reaches the TLS policy without any file."""
        pem = (
            Path(__file__).resolve().parents[1]
            / "fixtures"
            / tests.c.Tests.TLS_CA_PEM_FIXTURE
        ).read_text(encoding="utf-8")
        config = tests.m.Ldap.ConnectionConfig(use_ssl=True, ca_certs_data=pem)

        tls = tests.u.Tests.not_none(tests.u.Ldap.create_connection_server(config).tls)

        tests.u.Tests.that(tls.ca_certs_data, eq=pem)
        tests.u.Tests.that(tls.ca_certs_file, none=True)

    @staticmethod
    def test_in_memory_ca_rejects_contradictions() -> None:
        """A non-PEM text, a missing TLS mode, or a second CA source is refused."""
        pem = (
            Path(__file__).resolve().parents[1]
            / "fixtures"
            / tests.c.Tests.TLS_CA_PEM_FIXTURE
        ).read_text(encoding="utf-8")
        with flext_infra.FlextInfraTestRunner.nodes.raises(tests.c.ValidationError):
            tests.m.Ldap.ConnectionConfig(
                use_ssl=True, ca_certs_data="not a certificate"
            )
        with flext_infra.FlextInfraTestRunner.nodes.raises(
            tests.c.ValidationError,
            match=tests.c.Tests.TLS_OPTIONS_REQUIRE_TLS_ERROR,
        ):
            tests.m.Ldap.ConnectionConfig(ca_certs_data=pem)
        with flext_infra.FlextInfraTestRunner.nodes.raises(
            tests.c.ValidationError,
            match=tests.c.Tests.TLS_CA_CONTRADICTS_NONE_ERROR,
        ):
            tests.m.Ldap.ConnectionConfig(
                use_ssl=True,
                tls_validate=tests.c.Ldap.TlsValidation.NONE,
                ca_certs_data=pem,
            )
