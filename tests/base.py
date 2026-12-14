"""Service base for flext-ldap tests.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import override

from flext_tests.base import FlextTestsServiceBase

import flext_ldap
import tests
from tests import p


class TestsFlextLdapServiceBase[TDomainResult: p.Base = p.Base](
    FlextTestsServiceBase[TDomainResult],
):
    """LDAP test service base with source and test settings namespaces."""

    # NOTE (multi-agent): flext-tests owns fetch_settings; this project
    # declares only its more-specific bootstrap settings type.
    @classmethod
    @override
    def runtime_bootstrap_options(cls) -> p.RuntimeBootstrapOptions:
        return flext_ldap.m.RuntimeBootstrapOptions(
            settings_type=tests.TestsFlextLdapSettings
        )


s = TestsFlextLdapServiceBase

__all__: list[str] = ["TestsFlextLdapServiceBase", "s"]
