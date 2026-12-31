# AGENTS.md — flext-ldap

Law: `~/.agents/rules/law.md`. Workspace contract: the branch-matched
[FLEXT root](https://github.com/flext-sh/flext/blob/0.12.0-dev/AGENTS.md)
(`../AGENTS.md` inside the workspace). This file holds only this package's facts.

**Package:** `flext_ldap` · deps: `flext-cli`, `flext-core`, `flext-ldif`

## Overview

Enterprise LDAP operations library. Base for the LDAP Singer connectors
(`flext-tap-ldap`, `flext-target-ldap`, `flext-dbt-ldap`).

## Structure

```text
src/flext_ldap/
├── api.py            # FlextLdap facade, composed from FlextLdapConnection
│                     # + FlextLdapSync + FlextLdapApiRuntime
├── base.py
├── adapters/         # LDAP adapter implementations
├── services/         # connection / runtime / synchronization services
├── constants.py typings.py protocols.py models.py utilities.py   # AUTO-GENERATED facets
└── _constants? _models/ _utilities/                              # private impl
```

## Code Map

| Symbol                | Kind  | Location          | Role                                 |
| --------------------- | ----- | ----------------- | ------------------------------------ |
| `FlextLdap`           | class | `api.py`          | facade (connection + sync + runtime) |
| `FlextLdapConnection` | class | adapters/services | connection lifecycle                 |
| `FlextLdapSync`       | class | services          | directory synchronization            |

## Anti-Patterns / Gotchas

- **Use the `FlextLdap` facade** — do not reach into `adapters/` or `services/`
  internals directly.
- LDIF parsing/serialization is delegated to `flext-ldif` (registry-selected dialects),
  not reimplemented here.

## Conventions (specific to this package)

- Config/settings canonical pattern: ADR-005 (SSOT) and ADR-024 (DI config contract).
- Codemod governance (ast-grep + make mod): ADR-014.

## Commands

Run from the workspace root (selector-free; the root dispatcher routes to every
member — `PROJECT=` is not a root Make variable):

```bash
make check
make tests
```
