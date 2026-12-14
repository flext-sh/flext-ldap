"""Test model definitions extending src models for centralized test objects.

This module provides test-specific model extensions that inherit from
src/flext_ldap/models.py classes. This centralizes test objects without
duplicating parent class functionality.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import override

from flext_tests import FlextTestsModels

import tests
from tests import FlextLdapModels, TestsFlextLdapServiceBase, p


class TestsFlextLdapModels(FlextLdapModels, FlextTestsModels):
    """Test models composed from TestsFlextModels plus m."""

    class Tests(FlextTestsModels.Tests):
        """Test fixture models namespace."""

        FAIL_ERROR_MESSAGE = "nope"

        class SuccessService(TestsFlextLdapServiceBase[bool]):
            """Test service that always succeeds."""

            @override
            def execute(self) -> p.Result[bool]:
                return tests.r[bool].ok(value=True)

        class FailService(TestsFlextLdapServiceBase[bool]):
            """Test service that always fails."""

            @override
            def execute(self) -> p.Result[bool]:
                return tests.r[bool].fail(
                    TestsFlextLdapModels.Tests.FAIL_ERROR_MESSAGE,
                )


# Short aliases for tests
m = TestsFlextLdapModels

__all__: list[str] = ["TestsFlextLdapModels", "m"]
