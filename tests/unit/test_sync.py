"""Behavioral unit tests for LDAP sync via the public facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from pathlib import Path

import flext_infra
import pytest

import tests
from tests import c, t, u

pytestmark = pytest.mark.unit


class TestsFlextLdapSync:
    """Assert observable sync contract through the public LDAP facade."""

    @staticmethod
    def test_execute_reports_not_connected_failure() -> None:
        """Verify execute reports not connected failure."""
        # Arrange / Act
        result = tests.ldap.execute()
        # Assert: placeholder mixin surfaces a failure, never a silent success
        error = u.Tests.fail(result)
        u.Tests.that(error, contains="Not connected")

    @pytest.mark.parametrize("phase", c.Tests.SYNC_FACADE_MISSING_FILE_PHASES)
    @staticmethod
    def test_sync_phase_entries_missing_file_fails_with_parse_error(
        phase: str,
    ) -> None:
        """Verify sync phase entries missing file fails with parse error."""
        # Arrange / Act
        result = tests.ldap.sync_phase_entries(
            Path(c.Tests.SYNC_FACADE_MISSING_LDIF_PATH),
            phase,
        )
        # Assert
        error = u.Tests.fail(result)
        u.Tests.that(error, contains="Failed to parse LDIF file")

    @pytest.mark.parametrize("phase", c.Tests.SYNC_FACADE_MISSING_FILE_PHASES)
    @staticmethod
    def test_sync_multiple_phases_missing_file_fails_with_not_found(
        phase: str,
    ) -> None:
        """Verify sync multiple phases missing file fails with not found."""
        # Arrange / Act
        result = tests.ldap.sync_multiple_phases({
            phase: Path(c.Tests.SYNC_FACADE_MISSING_LDIF_PATH),
        })
        # Assert
        error = u.Tests.fail(result)
        u.Tests.that(error, contains="not found")

    @staticmethod
    def test_sync_multiple_phases_missing_file_fails_when_stop_on_error(
        tmp_path: Path,
    ) -> None:
        """Verify sync multiple phases missing file fails when stop on error."""
        # Arrange
        missing_file = tmp_path / c.Tests.SYNC_FACADE_USERS_LDIF_FILENAME
        # Act
        result = tests.ldap.sync_multiple_phases(
            {c.Tests.SYNC_FACADE_PHASE_NAME_USERS: missing_file},
            settings=tests.m.Ldap.SyncPhaseConfig(stop_on_error=True),
        )
        # Assert
        u.Tests.fail(result)

    @staticmethod
    def test_sync_phase_entries_empty_ldif_succeeds_with_zeroed_result(
        tmp_path: Path,
    ) -> None:
        """Verify sync phase entries empty ldif succeeds with zeroed result."""
        # Arrange
        ldif_file = tmp_path / c.Tests.SYNC_FACADE_USERS_LDIF_FILENAME
        ldif_file.write_text("", encoding="utf-8")
        # Act
        summary = u.Tests.ok(
            tests.ldap.sync_phase_entries(
                ldif_file,
                c.Tests.SYNC_FACADE_PHASE_NAME_USERS,
            ),
        )
        # Assert: public PhaseSyncResult contract for an empty phase
        u.Tests.that(
            summary.phase_name,
            eq=c.Tests.SYNC_FACADE_PHASE_NAME_USERS,
        )
        u.Tests.that(summary.total_entries, eq=0)
        u.Tests.that(summary.synced, eq=0)
        u.Tests.that(summary.failed, eq=0)
        u.Tests.that(summary.skipped, eq=0)
        u.Tests.that(summary.success_rate, eq=100.0)

    @staticmethod
    def test_sync_multiple_phases_empty_ldif_succeeds_with_aggregate_result(
        tmp_path: Path,
    ) -> None:
        """Verify sync multiple phases empty ldif succeeds with aggregate."""
        # Arrange
        ldif_file = tmp_path / c.Tests.SYNC_FACADE_USERS_LDIF_FILENAME
        ldif_file.write_text("", encoding="utf-8")
        # Act
        aggregate = u.Tests.ok(
            tests.ldap.sync_multiple_phases({
                c.Tests.SYNC_FACADE_PHASE_NAME_USERS: ldif_file,
            }),
        )
        # Assert: public MultiPhaseSyncResult contract
        u.Tests.that(aggregate.overall_success, eq=True)
        u.Tests.that(aggregate.total_entries, eq=0)
        u.Tests.that(aggregate.total_synced, eq=0)
        u.Tests.that(
            c.Tests.SYNC_FACADE_PHASE_NAME_USERS in aggregate.phase_results,
            eq=True,
        )

    @pytest.mark.parametrize(
        "callback",
        [None, u.Tests.single_phase_cb, u.Tests.multi_phase_cb],
    )
    @staticmethod
    def test_sync_phase_entries_accepts_valid_callback_arities(
        tmp_path: Path,
        callback: t.Ldap.ProgressCallbackUnion | None,
    ) -> None:
        """Verify sync phase entries accepts valid callback arities."""
        # Arrange: a real entry forces callback normalization + batch upsert
        ldif_file = tmp_path / c.Tests.SYNC_FACADE_USERS_LDIF_FILENAME
        ldif_file.write_text(
            c.Tests.SYNC_FACADE_SINGLE_ENTRY_LDIF,
            encoding="utf-8",
        )
        # Act: single- and multi-phase signatures (and no callback) are all accepted;
        # without a live server the batch stage fails rather than raising TypeError.
        result = tests.ldap.sync_phase_entries(
            ldif_file,
            c.Tests.SYNC_FACADE_PHASE_NAME_USERS,
            settings=tests.m.Ldap.SyncPhaseConfig(progress_callback=callback),
        )
        # Assert
        u.Tests.fail(result)

    @staticmethod
    def test_sync_phase_entries_rejects_invalid_callback_arity(
        tmp_path: Path,
    ) -> None:
        """Verify sync phase entries rejects invalid callback arity."""
        # Arrange
        ldif_file = tmp_path / c.Tests.SYNC_FACADE_USERS_LDIF_FILENAME
        ldif_file.write_text(
            c.Tests.SYNC_FACADE_SINGLE_ENTRY_LDIF,
            encoding="utf-8",
        )
        # Act / Assert: an unsupported arity is a contract violation, not a failure
        # result
        with flext_infra.FlextInfraTestRunner.nodes.raises(
            TypeError, match="single-phase"
        ):
            tests.ldap.sync_phase_entries(
                ldif_file,
                c.Tests.SYNC_FACADE_PHASE_NAME_USERS,
                settings=tests.m.Ldap.SyncPhaseConfig(
                    progress_callback=u.Tests.invalid_phase_cb,
                ),
            )

    @staticmethod
    def test_sync_multiple_phases_unparsable_file_fails_without_stop_on_error(
        tmp_path: Path,
    ) -> None:
        """Verify sync multiple phases unparsable file fails without stop on."""
        # Arrange
        bad_ldif = tmp_path / c.Tests.SYNC_FACADE_USERS_LDIF_FILENAME
        bad_ldif.write_bytes(b"not valid ldif content\x00\xff")
        # Act
        result = tests.ldap.sync_multiple_phases(
            {c.Tests.SYNC_FACADE_PHASE_NAME_USERS: bad_ldif},
            settings=tests.m.Ldap.SyncPhaseConfig(stop_on_error=False),
        )
        # Assert: aggregate reports failure honestly instead of masking the bad phase
        u.Tests.fail(result)
