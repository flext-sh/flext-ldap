"""Tests for models sync.

Copyright (c) 2026 FLEXT Team. All rights reserved.
tests/unit/test_models_sync
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import flext_infra
import pytest

import tests

pytestmark = pytest.mark.unit


class TestsFlextLdapModelsSync:
    """TestsFlextLdapModelsSync: test methods."""

    """Behavioral contract of the LDAP sync result models.

    Every test exercises the public model surface only: constructor
    validation, declared field values, computed fields, MRO-inherited
    fields, model_validate coercion, and model_dump round-trips.
    """

    # ── BatchUpsertResult: counts + success_rate computed field ────────

    @staticmethod
    def test_batch_upsert_tracks_all_counts() -> None:
        """Verify batch upsert tracks all counts."""
        result = tests.m.Ldap.BatchUpsertResult(
            total_processed=tests.c.Tests.SYNC_UPSERT_BATCH_TOTAL,
            successful=tests.c.Tests.SYNC_UPSERT_BATCH_SUCCESSFUL,
            failed=tests.c.Tests.SYNC_UPSERT_BATCH_FAILED,
            results=[],
        )
        tests.u.Tests.that(
            result.total_processed,
            eq=tests.c.Tests.SYNC_UPSERT_BATCH_TOTAL,
        )
        tests.u.Tests.that(
            result.successful,
            eq=tests.c.Tests.SYNC_UPSERT_BATCH_SUCCESSFUL,
        )
        tests.u.Tests.that(result.failed, eq=tests.c.Tests.SYNC_UPSERT_BATCH_FAILED)

    @pytest.mark.parametrize(
        ("total", "successful", "expected_rate"),
        [(100, 90, 0.9), (10, 10, 1.0), (4, 1, 0.25), (0, 0, 0.0)],
    )
    @staticmethod
    def test_batch_upsert_success_rate_is_successful_over_total(
        total: int,
        successful: int,
        expected_rate: float,
    ) -> None:
        """Verify batch upsert success rate is successful over total."""
        result = tests.m.Ldap.BatchUpsertResult(
            total_processed=total,
            successful=successful,
            results=[],
        )
        tests.u.Tests.that(result.success_rate, eq=expected_rate)

    @staticmethod
    def test_batch_upsert_success_rate_appears_in_dump() -> None:
        """Verify batch upsert success rate appears in dump."""
        result = tests.m.Ldap.BatchUpsertResult(
            total_processed=100,
            successful=90,
            results=[],
        )
        tests.u.Tests.that(result.model_dump(), kv={"success_rate": 0.9})

    @staticmethod
    def test_batch_upsert_results_validate_to_upsert_models() -> None:
        """Verify batch upsert results validate to upsert models."""
        result = tests.m.Ldap.BatchUpsertResult.model_validate({
            "results": [
                {
                    "success": True,
                    "dn": tests.c.Tests.RFC_DEFAULT_BASE_DN,
                    tests.c.ContextScope.OPERATION: tests.c.Ldap.OperationType.ADD,
                },
            ],
        })
        tests.u.Tests.that(result.results[0], is_=tests.m.Ldap.UpsertResult)
        tests.u.Tests.that(
            result.results[0].operation, eq=tests.c.Ldap.OperationType.ADD
        )

    @staticmethod
    def test_batch_upsert_defaults_to_empty_results() -> None:
        """Verify batch upsert defaults to empty results."""
        result = tests.m.Ldap.BatchUpsertResult(results=[])
        tests.u.Tests.that(result.results, empty=True)
        tests.u.Tests.that(result.success_rate, eq=0.0)

    # ── LdapBatchStats: counters + validation invariants ───────────────

    @staticmethod
    def test_batch_stats_custom_counts() -> None:
        """Verify batch stats custom counts."""
        stats = tests.m.Ldap.LdapBatchStats(
            synced=tests.c.Tests.SYNC_BATCH_STATS_SYNCED,
            failed=tests.c.Tests.SYNC_BATCH_STATS_FAILED,
            skipped=tests.c.Tests.SYNC_BATCH_STATS_SKIPPED,
        )
        tests.u.Tests.that(
            stats,
            attr_eq={
                "synced": tests.c.Tests.SYNC_BATCH_STATS_SYNCED,
                "failed": tests.c.Tests.SYNC_BATCH_STATS_FAILED,
                "skipped": tests.c.Tests.SYNC_BATCH_STATS_SKIPPED,
            },
        )

    @staticmethod
    def test_batch_stats_defaults_to_zero() -> None:
        """Verify batch stats defaults to zero."""
        stats = tests.m.Ldap.LdapBatchStats()
        tests.u.Tests.that(
            stats,
            attr_eq={
                "synced": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
                "failed": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
                "skipped": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
            },
        )

    @pytest.mark.parametrize("field", ["synced", "failed", "skipped"])
    @staticmethod
    def test_batch_stats_rejects_negative_counters(field: str) -> None:
        """Verify batch stats rejects negative counters."""
        with flext_infra.FlextInfraTestRunner.nodes.raises(tests.c.ValidationError):
            tests.m.Ldap.LdapBatchStats(**{field: -1})

    # ── ConversionMetadata: tracked change contract ────────────────────

    @staticmethod
    def test_conversion_metadata_tracks_changes() -> None:
        """Verify conversion metadata tracks changes."""
        metadata = tests.m.Ldap.ConversionMetadata(
            source_attributes=list(tests.c.Tests.SYNC_METADATA_SOURCE_ATTRIBUTES),
            source_dn=tests.c.Tests.ENTRY_DN_USER_EXAMPLE,
            removed_attributes=list(tests.c.Tests.SYNC_METADATA_REMOVED_ATTRIBUTES),
            dn_changed=True,
            converted_dn=tests.c.Tests.ENTRY_DN_USER_NEW,
        )
        tests.u.Tests.that(
            metadata.source_attributes,
            len=len(tests.c.Tests.SYNC_METADATA_SOURCE_ATTRIBUTES),
        )
        tests.u.Tests.that(
            metadata.removed_attributes,
            has=tests.c.Tests.SYNC_METADATA_REMOVED_ATTRIBUTES[0],
        )
        tests.u.Tests.that(metadata.dn_changed, eq=True)
        tests.u.Tests.that(metadata.converted_dn, eq=tests.c.Tests.ENTRY_DN_USER_NEW)

    @staticmethod
    def test_conversion_metadata_defaults_report_no_changes() -> None:
        """Verify conversion metadata defaults report no changes."""
        metadata = tests.m.Ldap.ConversionMetadata()
        tests.u.Tests.that(metadata.source_attributes, empty=True)
        tests.u.Tests.that(metadata.removed_attributes, empty=True)
        tests.u.Tests.that(metadata.dn_changed, eq=False)
        tests.u.Tests.that(metadata.source_dn, eq="")

    # ── MultiPhaseSyncResult: aggregation + nested validation ──────────

    @staticmethod
    def test_multi_phase_aggregates_overall_totals() -> None:
        """Verify multi phase aggregates overall totals."""
        result = tests.m.Ldap.MultiPhaseSyncResult(
            total_entries=tests.c.Tests.SYNC_MULTI_PHASE_TOTAL_ENTRIES,
            total_synced=tests.c.Tests.SYNC_MULTI_PHASE_TOTAL_SYNCED,
            total_failed=tests.c.Tests.SYNC_MULTI_PHASE_TOTAL_FAILED,
            total_skipped=tests.c.Tests.SYNC_MULTI_PHASE_TOTAL_SKIPPED,
            overall_success_rate=tests.c.Tests.SYNC_MULTI_PHASE_OVERALL_SUCCESS_RATE,
            total_duration_seconds=tests.c.Tests.SYNC_MULTI_PHASE_TOTAL_DURATION,
            overall_success=True,
        )
        tests.u.Tests.that(
            result.total_synced,
            eq=tests.c.Tests.SYNC_MULTI_PHASE_TOTAL_SYNCED,
        )
        tests.u.Tests.that(result.overall_success, eq=True)

    @staticmethod
    def test_multi_phase_defaults_report_empty_success() -> None:
        """Verify multi phase defaults report empty success."""
        result = tests.m.Ldap.MultiPhaseSyncResult()
        tests.u.Tests.that(result.phase_results, empty=True)
        tests.u.Tests.that(result.overall_success, eq=True)
        tests.u.Tests.that(
            result.total_synced, eq=tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT
        )

    @staticmethod
    def test_multi_phase_retains_typed_phase_result() -> None:
        """Verify multi phase retains typed phase result."""
        phase = tests.m.Ldap.PhaseSyncResult(
            phase_name=tests.c.Tests.SYNC_PHASE_NAME,
            total_entries=tests.c.Tests.SYNC_PHASE_TOTAL_ENTRIES,
            synced=tests.c.Tests.SYNC_PHASE_RESULTS_SYNCED,
            failed=tests.c.Tests.SYNC_PHASE_RESULTS_FAILED,
            skipped=tests.c.Tests.SYNC_PHASE_RESULTS_SKIPPED,
            duration_seconds=tests.c.Tests.SYNC_PHASE_RESULTS_DURATION,
            success_rate=tests.c.Tests.SYNC_PHASE_RESULTS_SUCCESS_RATE,
        )
        result = tests.m.Ldap.MultiPhaseSyncResult(
            phase_results={tests.c.Tests.SYNC_PHASE_NAME: phase},
        )
        tests.u.Tests.that(result.phase_results, keys=[tests.c.Tests.SYNC_PHASE_NAME])
        stored = result.phase_results[tests.c.Tests.SYNC_PHASE_NAME]
        tests.u.Tests.that(stored, is_=tests.m.Ldap.PhaseSyncResult)
        tests.u.Tests.that(stored.synced, eq=tests.c.Tests.SYNC_PHASE_RESULTS_SYNCED)

    @staticmethod
    def test_multi_phase_coerces_dict_payloads_to_phase_models() -> None:
        """Verify multi phase coerces dict payloads to phase models."""
        result = tests.m.Ldap.MultiPhaseSyncResult.model_validate({
            "phase_results": {
                tests.c.Tests.SYNC_PHASE_NAME: {
                    "phase_name": tests.c.Tests.SYNC_PHASE_NAME,
                    "total_entries": tests.c.Tests.SYNC_PHASE_TOTAL_ENTRIES,
                    "synced": tests.c.Tests.SYNC_PHASE_RESULTS_SYNCED,
                    "failed": tests.c.Tests.SYNC_PHASE_RESULTS_FAILED,
                    "skipped": tests.c.Tests.SYNC_PHASE_RESULTS_SKIPPED,
                    tests.c.MetadataKey.DURATION_SECONDS: (
                        tests.c.Tests.SYNC_PHASE_RESULTS_DURATION
                    ),
                    "success_rate": tests.c.Tests.SYNC_PHASE_RESULTS_SUCCESS_RATE,
                },
            },
        })
        phase_result = result.phase_results[tests.c.Tests.SYNC_PHASE_NAME]
        tests.u.Tests.that(phase_result, is_=tests.m.Ldap.PhaseSyncResult)
        tests.u.Tests.that(
            phase_result.synced,
            eq=tests.c.Tests.SYNC_PHASE_RESULTS_SYNCED,
        )

    # ── LdapOperationResult: field + factory contract ──────────────────

    @staticmethod
    def test_operation_result_carries_enum() -> None:
        """Verify operation result carries enum."""
        result = tests.m.Ldap.LdapOperationResult(
            operation=tests.c.Ldap.UpsertOperation.ADDED
        )
        tests.u.Tests.that(result.operation, eq=tests.c.Ldap.UpsertOperation.ADDED)

    @staticmethod
    def test_operation_result_factory_builds_from_operation() -> None:
        """Verify operation result factory builds from operation."""
        result = tests.m.Ldap.LdapOperationResult(
            operation=tests.c.Ldap.UpsertOperation.ADDED
        )
        tests.u.Tests.that(result, is_=tests.m.Ldap.LdapOperationResult)
        tests.u.Tests.that(result.operation, eq=tests.c.Ldap.UpsertOperation.ADDED)

    # ── PhaseSyncResult: stats + LdapBatchStats inheritance ────────────

    @staticmethod
    def test_phase_sync_result_captures_phase_stats() -> None:
        """Verify phase sync result captures phase stats."""
        result = tests.m.Ldap.PhaseSyncResult(
            phase_name=tests.c.Tests.SYNC_PHASE_NAME,
            total_entries=tests.c.Tests.SYNC_PHASE_TOTAL_ENTRIES,
            synced=tests.c.Tests.SYNC_PHASE_SYNCED,
            failed=tests.c.Tests.SYNC_PHASE_FAILED,
            skipped=tests.c.Tests.SYNC_PHASE_SKIPPED,
            duration_seconds=tests.c.Tests.SYNC_PHASE_DURATION,
            success_rate=tests.c.Tests.SYNC_PHASE_SUCCESS_RATE,
        )
        tests.u.Tests.that(result.phase_name, eq=tests.c.Tests.SYNC_PHASE_NAME)
        tests.u.Tests.that(result.synced, eq=tests.c.Tests.SYNC_PHASE_SYNCED)
        tests.u.Tests.that(
            result.success_rate, eq=tests.c.Tests.SYNC_PHASE_SUCCESS_RATE
        )

    @staticmethod
    def test_phase_sync_result_exposes_inherited_batch_counters() -> None:
        """Verify phase sync result exposes inherited batch counters."""
        result = tests.m.Ldap.PhaseSyncResult(
            phase_name=tests.c.Tests.SYNC_PHASE_NAME,
            synced=tests.c.Tests.SYNC_PHASE_SYNCED,
            failed=tests.c.Tests.SYNC_PHASE_FAILED,
            skipped=tests.c.Tests.SYNC_PHASE_SKIPPED,
        )
        tests.u.Tests.that(
            result,
            attr_eq={
                "synced": tests.c.Tests.SYNC_PHASE_SYNCED,
                "failed": tests.c.Tests.SYNC_PHASE_FAILED,
                "skipped": tests.c.Tests.SYNC_PHASE_SKIPPED,
            },
        )

    @staticmethod
    def test_phase_sync_result_defaults_to_zero_counters() -> None:
        """Verify phase sync result defaults to zero counters."""
        result = tests.m.Ldap.PhaseSyncResult()
        tests.u.Tests.that(
            result,
            attr_eq={
                "synced": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
                "failed": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
                "skipped": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
                "total_entries": tests.c.Tests.SYNC_DEFAULT_ZERO_COUNT,
            },
        )
        tests.u.Tests.that(result.success_rate, eq=0.0)


class TestsFlextLdapModelsSyncUpsert(TestsFlextLdapModelsSync):
    """TestsFlextLdapModelsSyncUpsert: test methods."""

    # ── UpsertResult: success / failure contract ───────────────────────

    @staticmethod
    def test_upsert_success_has_no_error() -> None:
        """Verify upsert success has no error."""
        result = tests.m.Ldap.UpsertResult(
            success=True,
            dn=tests.c.Tests.RFC_DEFAULT_BASE_DN,
            operation=tests.c.Ldap.OperationType.ADD,
        )
        tests.u.Tests.that(result.success, eq=True)
        tests.u.Tests.that(result.error, none=True)
        tests.u.Tests.that(result.dn, eq=tests.c.Tests.RFC_DEFAULT_BASE_DN)

    @staticmethod
    def test_upsert_failure_carries_error_message() -> None:
        """Verify upsert failure carries error message."""
        result = tests.m.Ldap.UpsertResult(
            success=False,
            dn=tests.c.Tests.RFC_DEFAULT_BASE_DN,
            operation=tests.c.Ldap.OperationType.ADD,
            error=tests.c.Tests.SYNC_ENTRY_ALREADY_EXISTS,
        )
        tests.u.Tests.that(result.success, eq=False)
        tests.u.Tests.that(result.error, eq=tests.c.Tests.SYNC_ENTRY_ALREADY_EXISTS)

    @staticmethod
    def test_upsert_defaults_are_empty_and_unsuccessful() -> None:
        """Verify upsert defaults are empty and unsuccessful."""
        result = tests.m.Ldap.UpsertResult()
        tests.u.Tests.that(result.success, eq=False)
        tests.u.Tests.that(result.dn, eq="")
        tests.u.Tests.that(result.operation, eq="")
        tests.u.Tests.that(result.error, none=True)

    @staticmethod
    def test_upsert_survives_dump_and_revalidate() -> None:
        """Verify upsert survives dump and revalidate."""
        original = tests.m.Ldap.UpsertResult(
            success=True,
            dn=tests.c.Tests.RFC_DEFAULT_BASE_DN,
            operation=tests.c.Ldap.OperationType.ADD,
        )
        restored = tests.m.Ldap.UpsertResult.model_validate(original.model_dump())
        tests.u.Tests.that(restored, eq=original)
