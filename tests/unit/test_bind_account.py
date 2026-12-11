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

import pytest

from tests import c, e, ldap, m, p, u

pytestmark = [pytest.mark.unit]


class TestsFlextLdapBindAccount:
    """Account bind contract, asserted through the public facade only."""

    @staticmethod
    @contextmanager
    def _peer(
        *,
        reply: bytes | None,
        close_on_accept: bool = False,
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
        listener.bind((c.Tests.BIND_PEER_HOST, 0))
        listener.listen(1)
        received: list[bytes] = []

        def serve() -> None:
            connection, _ = listener.accept()
            with connection:
                if close_on_accept:
                    return
                buffer = b""
                answered = False
                while chunk := connection.recv(c.Tests.BIND_PEER_RECV_BYTES):
                    received.append(chunk)
                    buffer += chunk
                    while (
                        message := TestsFlextLdapBindAccount._take_message(buffer)
                    ) is not None:
                        buffer = buffer[len(message) :]
                        is_bind = (
                            message[
                                TestsFlextLdapBindAccount._operation_offset(
                                    message,
                                )
                            ]
                            == c.Tests.BIND_REQUEST_TAG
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
            worker.join(timeout=c.Tests.BIND_PEER_JOIN_SECONDS)

    @staticmethod
    def _config(port: int) -> p.Ldap.ConnectionConfig:
        """Build the account bind configuration for the loopback peer.

        Returns:
            The resulting ``m.Ldap.ConnectionConfig``.

        """
        return m.Ldap.ConnectionConfig(
            host=c.Tests.BIND_PEER_HOST,
            port=port,
            bind_dn=c.Tests.BIND_USER_DN,
            bind_password=c.Tests.BIND_USER_PASSWORD,
            timeout=c.Tests.BIND_PEER_TIMEOUT_SECONDS,
        )

    @staticmethod
    def _header_size(message: bytes) -> int:
        """Return the size of a BER message's sequence header.

        Returns:
            The header length in bytes (short or long length form).

        """
        length_byte = message[1]
        if length_byte < c.Tests.BER_SHORT_FORM_LIMIT:
            return c.Tests.BER_SEQUENCE_HEADER_BYTES
        return c.Tests.BER_SEQUENCE_HEADER_BYTES + (length_byte & 0x7F)

    @staticmethod
    def _take_message(buffer: bytes) -> bytes | None:
        """Pop one complete BER message from ``buffer``.

        Returns:
            The complete message, or ``None`` while it is still incomplete.

        """
        if len(buffer) < c.Tests.BER_SEQUENCE_HEADER_BYTES:
            return None
        length_byte = buffer[1]
        if length_byte < c.Tests.BER_SHORT_FORM_LIMIT:
            header, length = c.Tests.BER_SEQUENCE_HEADER_BYTES, length_byte
        else:
            width = length_byte & 0x7F
            header = c.Tests.BER_SEQUENCE_HEADER_BYTES + width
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
        with self._peer(reply=c.Tests.BIND_RESPONSE_SUCCESS) as (port, _):
            answer = ldap.bind_account(self._config(port)).value

        u.Tests.that(answer.accepted, eq=True)
        u.Tests.that(answer.code, eq=0)
        u.Tests.that(answer.description, eq=c.Tests.BIND_DESCRIPTION_SUCCESS)
        u.Tests.that(answer.dn, eq=c.Tests.BIND_USER_DN)

    def test_refused_bind_is_data_not_failure(self) -> None:
        """A refusal keeps its LDAP code and description as a successful answer."""
        with self._peer(reply=c.Tests.BIND_RESPONSE_INVALID_CREDENTIALS) as (port, _):
            result = ldap.bind_account(self._config(port))

        u.Tests.that(result.success, eq=True)
        u.Tests.that(result.value.accepted, eq=False)
        u.Tests.that(result.value.code, eq=c.Tests.BIND_CODE_INVALID_CREDENTIALS)
        u.Tests.that(
            result.value.description,
            eq=c.Tests.BIND_DESCRIPTION_INVALID_CREDENTIALS,
        )

    def test_peer_disconnect_is_typed_with_native_cause(self) -> None:
        """A peer that drops before any LDAP response fails as typed error."""
        with self._peer(reply=None, close_on_accept=True) as (port, _):
            result = ldap.bind_account(self._config(port))

        u.Tests.that(result.failure, eq=True)
        failure = u.Tests.not_none(result.exception)
        u.Tests.that(isinstance(failure, e.FlextConnectionError), eq=True)
        u.Tests.that(isinstance(failure.__cause__, c.Ldap.EXC_CONNECTION), eq=True)

    def test_timeout_is_typed_with_native_cause(self) -> None:
        """A peer that never answers fails as a typed timeout with the native cause."""
        with self._peer(reply=None) as (port, _):
            result = ldap.bind_account(self._config(port))

        u.Tests.that(result.failure, eq=True)
        failure = u.Tests.not_none(result.exception)
        u.Tests.that(isinstance(failure, e.FlextTimeoutError), eq=True)
        u.Tests.that(isinstance(failure.__cause__, c.Ldap.EXC_TIMEOUT), eq=True)

    def test_bind_sends_only_the_bind_and_the_unbind(self) -> None:
        """No server detection: the peer sees one bind request, then the unbind."""
        with self._peer(reply=c.Tests.BIND_RESPONSE_SUCCESS) as (port, received):
            _ = ldap.bind_account(self._config(port)).value

        messages = self._messages(b"".join(received))
        u.Tests.that(len(messages), eq=2)
        u.Tests.that(
            messages[0][c.Tests.BER_MESSAGE_ID_BYTES + 2],
            eq=c.Tests.BIND_REQUEST_TAG,
        )
        u.Tests.that(
            messages[1][c.Tests.BER_MESSAGE_ID_BYTES + 2],
            eq=c.Tests.BIND_UNBIND_REQUEST_TAG,
        )

    @staticmethod
    def test_missing_credentials_fail_before_any_connection() -> None:
        """An account bind without bind_dn and bind_password is refused locally."""
        for config in (
            m.Ldap.ConnectionConfig(),
            m.Ldap.ConnectionConfig(bind_dn=c.Tests.BIND_USER_DN, bind_password=""),
            m.Ldap.ConnectionConfig(
                bind_dn="",
                bind_password=c.Tests.BIND_USER_PASSWORD,
            ),
        ):
            u.Tests.that(ldap.bind_account(config).failure, eq=True)

    @staticmethod
    def test_in_memory_ca_reaches_the_tls_policy() -> None:
        """The PEM CA text reaches the TLS policy without any file."""
        pem = (
            Path(__file__).resolve().parents[1]
            / "fixtures"
            / c.Tests.TLS_CA_PEM_FIXTURE
        ).read_text(encoding="utf-8")
        config = m.Ldap.ConnectionConfig(use_ssl=True, ca_certs_data=pem)

        tls = u.Tests.not_none(u.Ldap.create_connection_server(config).tls)

        u.Tests.that(tls.ca_certs_data, eq=pem)
        u.Tests.that(tls.ca_certs_file, none=True)

    @staticmethod
    def test_in_memory_ca_rejects_contradictions() -> None:
        """A non-PEM text, a missing TLS mode, or a second CA source is refused."""
        pem = (
            Path(__file__).resolve().parents[1]
            / "fixtures"
            / c.Tests.TLS_CA_PEM_FIXTURE
        ).read_text(encoding="utf-8")
        with u.Tests.raises(c.ValidationError):
            m.Ldap.ConnectionConfig(use_ssl=True, ca_certs_data="not a certificate")
        with u.Tests.raises(
            c.ValidationError,
            match=c.Tests.TLS_OPTIONS_REQUIRE_TLS_ERROR,
        ):
            m.Ldap.ConnectionConfig(ca_certs_data=pem)
        with u.Tests.raises(
            c.ValidationError,
            match=c.Tests.TLS_CA_CONTRADICTS_NONE_ERROR,
        ):
            m.Ldap.ConnectionConfig(
                use_ssl=True,
                tls_validate=c.Ldap.TlsValidation.NONE,
                ca_certs_data=pem,
            )
