"""Behavioral contract: LDAP services resolve the project settings.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import pytest

import flext_ldap
import tests

pytestmark = pytest.mark.unit


class TestsFlextLdapServiceSettingsContract:
    """The LDAP facade resolves the project settings, not the core root."""

    @staticmethod
    def test_facade_settings_resolve_project_settings() -> None:
        """Verify the facade settings expose the project LDAP branch."""
        resolved = tests.tm.instance(tests.ldap.settings, flext_ldap.FlextLdapSettings)
        tests.tm.that(resolved.Ldap.host, eq=flext_ldap.settings.Ldap.host)
        tests.tm.that(resolved.Ldap.port, eq=flext_ldap.settings.Ldap.port)
