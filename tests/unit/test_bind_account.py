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
        search_replies: Sequence[Sequence[bytes] | None] = (),
    ) -> Generator[tuple[int, Sequence[bytes]]]:
        """Serve one loopback connection and record what the client sent.

        Every complete request message is parsed from the stream; the first
        bind request is answered with ``reply`` carrying the request's own
        message id, exactly as a real server echoes it. Each search request
        takes the next scripted answer from ``search_replies``: the BER
        messages to send (each echoing the request id), or ``None`` to cut
        the connection; with none left the peer stays silent. Partially
        received messages are never answered.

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
                scripted = list(search_replies)
                while chunk := connection.recv(c.Tests.BIND_PEER_RECV_BYTES):
                    received.append(chunk)
                    buffer += chunk
                    while (
                        message := TestsFlextLdapBindAccount._take_message(buffer)
                    ) is not None:
                        buffer = buffer[len(message) :]
                        tag = message[
                            TestsFlextLdapBindAccount._operation_offset(message)
                        ]
                        is_bind = tag == c.Tests.BIND_REQUEST_TAG
                        if tag == c.Tests.SEARCH_REQUEST_TAG and scripted:
                            scripted_answer = scripted.pop(0)
                            if scripted_answer is None:
                                return
                            for part in scripted_answer:
                                connection.sendall(
                                    TestsFlextLdapBindAccount._with_message_id(
                                        part,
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
            # A client that never connected leaves the peer blocked in accept();
            # an empty connection ends it at once instead of waiting the join.
            try:
                socket.create_connection(
                    listener.getsockname(),
                    timeout=c.Tests.BIND_PEER_TIMEOUT_SECONDS,
                ).close()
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
    def _ber(tag: int, content: bytes) -> bytes:
        """Wrap ``content`` in one short-form BER element.

        Returns:
            The encoded element.

        """
        return bytes([tag, len(content)]) + content

    @staticmethod
    def _search_entry(dn: str) -> bytes:
        """Encode a SearchResultEntry for ``dn`` with no attributes.

        Returns:
            The LDAP message bytes (message id patched by the peer).

        """
        ber = TestsFlextLdapBindAccount._ber
        body = ber(c.Tests.BER_OCTET_STRING_TAG, dn.encode()) + ber(
            c.Tests.BER_SEQUENCE_TAG,
            b"",
        )
        return ber(
            c.Tests.BER_SEQUENCE_TAG,
            ber(c.Tests.BER_INTEGER_TAG, b"\x01")
            + ber(c.Tests.SEARCH_ENTRY_TAG, body),
        )

    @staticmethod
    def _search_done(code: int, description: str = "") -> bytes:
        """Encode a SearchResultDone carrying ``code``.

        Returns:
            The LDAP message bytes (message id patched by the peer).

        """
        ber = TestsFlextLdapBindAccount._ber
        body = (
            ber(c.Tests.BER_ENUMERATED_TAG, bytes([code]))
            + ber(c.Tests.BER_OCTET_STRING_TAG, b"")
            + ber(c.Tests.BER_OCTET_STRING_TAG, description.encode())
        )
        return ber(
            c.Tests.BER_SEQUENCE_TAG,
            ber(c.Tests.BER_INTEGER_TAG, b"\x01") + ber(c.Tests.SEARCH_DONE_TAG, body),
        )

    def _read_self(
        self,
        search_replies: Sequence[Sequence[bytes] | None],
    ) -> c.Ldap.ReadSelfState | None:
        """Bind with ``read_self`` against a peer scripted with ``search_replies``.

        Returns:
            The ``read_self`` state of the accepted answer.

        """
        with self._peer(
            reply=c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=search_replies,
        ) as (port, _):
            answer = ldap.bind_account(self._config(port), read_self=True).value
        u.Tests.that(answer.accepted, eq=True)
        return answer.read_self

    def test_read_self_readable(self) -> None:
        """The server returning the bind DN entry reports ``readable``."""
        state = self._read_self([
            [
                self._search_entry(c.Tests.BIND_USER_DN),
                self._search_done(0),
            ],
        ])

        u.Tests.that(state, eq=c.Ldap.ReadSelfState.READABLE)

    def test_read_self_not_readable(self) -> None:
        """A search answered without the entry reports ``not_readable``."""
        state = self._read_self([
            [self._search_done(c.Tests.SEARCH_CODE_NO_SUCH_OBJECT)],
        ])

        u.Tests.that(state, eq=c.Ldap.ReadSelfState.NOT_READABLE)

    def test_read_self_unknown_timeout(self) -> None:
        """A search that never gets an answer reports ``unknown_timeout``."""
        state = self._read_self([])

        u.Tests.that(state, eq=c.Ldap.ReadSelfState.UNKNOWN_TIMEOUT)

    def test_read_self_unknown_cut(self) -> None:
        """A connection dropped during the search reports ``unknown_cut``."""
        state = self._read_self([None])

        u.Tests.that(state, eq=c.Ldap.ReadSelfState.UNKNOWN_CUT)

    def test_read_self_is_opt_in_and_skipped_when_refused(self) -> None:
        """No read_self without the option, and none after a refused bind."""
        with self._peer(reply=c.Tests.BIND_RESPONSE_SUCCESS) as (port, received):
            plain = ldap.bind_account(self._config(port)).value
        with self._peer(reply=c.Tests.BIND_RESPONSE_INVALID_CREDENTIALS) as (port, _):
            refused = ldap.bind_account(self._config(port), read_self=True).value

        u.Tests.that(plain.read_self, none=True)
        u.Tests.that(refused.accepted, eq=False)
        u.Tests.that(refused.read_self, none=True)
        u.Tests.that(len(self._messages(b"".join(received))), eq=2)

    @staticmethod
    def _anonymous(port: int) -> p.Ldap.ConnectionConfig:
        """Build the credential-free configuration for the loopback peer.

        Returns:
            The resulting ``m.Ldap.ConnectionConfig``.

        """
        return m.Ldap.ConnectionConfig(
            host=c.Tests.BIND_PEER_HOST,
            port=port,
            timeout=c.Tests.BIND_PEER_TIMEOUT_SECONDS,
        )

    def test_lookup_dn_returns_the_dns_found(self) -> None:
        """Zero, one and two entries come back as the DN list."""
        for entries in (
            (),
            (c.Tests.LOOKUP_DN_FIRST,),
            (c.Tests.LOOKUP_DN_FIRST, c.Tests.LOOKUP_DN_SECOND),
        ):
            with self._peer(
                reply=c.Tests.BIND_RESPONSE_SUCCESS,
                search_replies=[
                    [*(self._search_entry(dn) for dn in entries), self._search_done(0)],
                ],
            ) as (port, _):
                answer = ldap.lookup_dn(
                    self._anonymous(port),
                    c.Tests.LOOKUP_BASE_DN,
                    c.Tests.LOOKUP_UID,
                ).value

            u.Tests.that(answer.status, eq=c.Ldap.DnLookupStatus.FOUND)
            u.Tests.that(answer.dns, eq=entries)

    def test_lookup_dn_size_limit_still_answers_with_two_dns(self) -> None:
        """A server cutting at the size limit still yields the two DNs found."""
        with self._peer(
            reply=c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=[
                [
                    self._search_entry(c.Tests.LOOKUP_DN_FIRST),
                    self._search_entry(c.Tests.LOOKUP_DN_SECOND),
                    self._search_done(c.Tests.SEARCH_CODE_SIZE_LIMIT),
                ],
            ],
        ) as (port, _):
            answer = ldap.lookup_dn(
                self._anonymous(port),
                c.Tests.LOOKUP_BASE_DN,
                c.Tests.LOOKUP_UID,
            ).value

        u.Tests.that(answer.status, eq=c.Ldap.DnLookupStatus.FOUND)
        u.Tests.that(len(answer.dns), eq=c.Ldap.DN_LOOKUP_SIZE_LIMIT)

    def test_lookup_dn_refused_anonymous_bind_is_data(self) -> None:
        """A refused anonymous bind keeps its code and description, no search."""
        with self._peer(reply=c.Tests.BIND_RESPONSE_INAPPROPRIATE_AUTH) as (
            port,
            received,
        ):
            result = ldap.lookup_dn(
                self._anonymous(port),
                c.Tests.LOOKUP_BASE_DN,
                c.Tests.LOOKUP_UID,
            )

        u.Tests.that(result.success, eq=True)
        u.Tests.that(result.value.status, eq=c.Ldap.DnLookupStatus.BIND_REFUSED)
        u.Tests.that(result.value.code, eq=c.Tests.BIND_CODE_INAPPROPRIATE_AUTH)
        u.Tests.that(
            result.value.description,
            eq=c.Tests.BIND_DESCRIPTION_INAPPROPRIATE_AUTH,
        )
        u.Tests.that(result.value.dns, eq=())
        sent = [
            message[self._operation_offset(message)]
            for message in self._messages(b"".join(received))
        ]
        u.Tests.that(c.Tests.SEARCH_REQUEST_TAG in sent, eq=False)

    def test_lookup_dn_search_failure_is_data(self) -> None:
        """A search the server refuses after the bind is an answer, not an error."""
        with self._peer(
            reply=c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=[
                [
                    self._search_done(
                        c.Tests.SEARCH_CODE_INSUFFICIENT_ACCESS,
                        c.Tests.SEARCH_DESCRIPTION_INSUFFICIENT_ACCESS,
                    ),
                ],
            ],
        ) as (port, _):
            result = ldap.lookup_dn(
                self._anonymous(port),
                c.Tests.LOOKUP_BASE_DN,
                c.Tests.LOOKUP_UID,
            )

        u.Tests.that(result.success, eq=True)
        u.Tests.that(result.value.status, eq=c.Ldap.DnLookupStatus.SEARCH_FAILED)
        u.Tests.that(result.value.code, eq=c.Tests.SEARCH_CODE_INSUFFICIENT_ACCESS)
        u.Tests.that(result.value.dns, eq=())

    def test_lookup_dn_sends_only_bind_search_unbind_with_the_plain_uid(self) -> None:
        """No detection or rootDSE read; the plain uid reaches the wire as given."""
        with self._peer(
            reply=c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=[[self._search_done(0)]],
        ) as (port, received):
            result = ldap.lookup_dn(
                self._anonymous(port),
                c.Tests.LOOKUP_BASE_DN,
                c.Tests.LOOKUP_UID,
            )

        stream = b"".join(received)
        tags = [
            message[self._operation_offset(message)]
            for message in self._messages(stream)
        ]
        u.Tests.that(result.success, eq=True)
        u.Tests.that(
            tags,
            eq=[
                c.Tests.BIND_REQUEST_TAG,
                c.Tests.SEARCH_REQUEST_TAG,
                c.Tests.BIND_UNBIND_REQUEST_TAG,
            ],
        )
        u.Tests.that(c.Tests.LOOKUP_UID.encode() in stream, eq=True)

    def test_lookup_dn_refuses_a_hostile_uid_before_any_search(self) -> None:
        """A uid with a filter-special character fails typed; no request is sent."""
        hostile = (
            c.Tests.LOOKUP_UID_HOSTILE,
            *(
                f"{c.Tests.LOOKUP_UID}{char}{c.Tests.LOOKUP_UID}"
                for char in sorted(c.Ldap.FILTER_VALUE_FORBIDDEN_CHARS)
            ),
        )
        with self._peer(
            reply=c.Tests.BIND_RESPONSE_SUCCESS,
            search_replies=[[self._search_done(0)]],
        ) as (port, received):
            results = [
                ldap.lookup_dn(self._anonymous(port), c.Tests.LOOKUP_BASE_DN, uid)
                for uid in hostile
            ]

        for result in results:
            u.Tests.that(result.failure, eq=True)
        u.Tests.that(b"".join(received), eq=b"")

    def test_lookup_dn_timeout_is_typed(self) -> None:
        """A peer that never answers the bind fails as a typed timeout."""
        with self._peer(reply=None) as (port, _):
            result = ldap.lookup_dn(
                self._anonymous(port),
                c.Tests.LOOKUP_BASE_DN,
                c.Tests.LOOKUP_UID,
            )

        u.Tests.that(result.failure, eq=True)
        u.Tests.that(isinstance(result.exception, e.FlextTimeoutError), eq=True)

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
