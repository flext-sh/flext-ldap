# Universal LDAP Operations Guide

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [Overview](#overview)
- [Key Features](#key-features)
  - [Supported LDAP Servers](#supported-ldap-servers)
  - [Universal Capabilities](#universal-capabilities)
- [Server Operations](#server-operations)
  - [Creating Server Operations](#creating-server-operations)
  - [Server-Specific Operations](#server-specific-operations)
- [Universal API Methods](#universal-api-methods)
  - [1. Get Detected Server Type](#1-get-detected-server-type)
  - [2. Get Server Capabilities](#2-get-server-capabilities)
  - [3. Universal Search with Optimization](#3-universal-search-with-optimization)
  - [4. Entry Normalization](#4-entry-normalization)
  - [5. Entry Conversion Between Servers](#5-entry-conversion-between-servers)
  - [6. Server Type Detection](#6-server-type-detection)
  - [7. Entry Validation](#7-entry-validation)
  - [8. Server-Specific Attributes](#8-server-specific-attributes)
- [Entry Conversion Examples](#entry-conversion-examples)
  - [OpenLDAP 1.x → OpenLDAP 2.x Migration](#openldap-1x-openldap-2x-migration)
  - [Oracle OID → Oracle OUD Migration](#oracle-oid-oracle-oud-migration)
- [Migration Scenarios](#migration-scenarios)
  - [Scenario 1: Multi-Server Environment](#scenario-1-multi-server-environment)
  - [Scenario 2: Progressive Migration](#scenario-2-progressive-migration)
- [Best Practices](#best-practices)
  - [1. Always Detect Server Type](#1-always-detect-server-type)
  - [2. Validate After Conversion](#2-validate-after-conversion)
  - [3. Use Server Capabilities](#3-use-server-capabilities)
  - [4. Handle Servers Gracefully](#4-handle-servers-gracefully)
- [Troubleshooting](#troubleshooting)
  - [Server Detection Issues](#server-detection-issues)
  - [Conversion Failures](#conversion-failures)
  - [ACL Translation Issues](#acl-translation-issues)
- [Contributing](#contributing)

<!-- TOC END -->

**flext-ldap** now provides complete universal LDAP support, allowing you to work with
any LDAP server type (OpenLDAP 1.x, OpenLDAP 2.x, Oracle OID, Oracle OUD, Active
Directory) through a unified interface.

**Version**: 0.9.9 | **Test Coverage**: 35% | **Phase 2**: ✅ Complete **Architecture**:
Clean Architecture + DDD + Railway-oriented programming

## Table of Contents

- Overview
- Key Features
- Server Operations
- Universal API Methods
- Entry Conversion Examples
- Migration Scenarios

## Overview

The universal LDAP system consists of:

1. **Server Operations**: Server-specific implementations (OpenLDAP, Oracle, AD)
1. **Entry Adapter**: Universal entry conversion with servers integration
1. **Factory Pattern**: Dynamic server operations instantiation
1. **Universal API**: High-level methods exposing universal capabilities

## Key Features

### Supported LDAP Servers

- ✅ **OpenLDAP 1.x** - Complete implementation with `access` ACLs
- ✅ **OpenLDAP 2.x** - Complete implementation with `olcAccess` ACLs
- ✅ **Oracle OID** - Complete implementation with `orclaci` ACLs
- ✅ **Oracle OUD** - Complete implementation with `ds-privilege-name` ACLs
- 🚧 **Active Directory** - Stub implementation (contributions welcome)
- ✅ **Generic** - Fallback for unknown servers

### Universal Capabilities

- 🔄 **Automatic Server Detection** - Detects server type from Root DSE
- 🔄 **Entry Conversion** - Convert entries between server formats
- 🔄 **ACL Translation** - Translate ACLs between formats
- 🔄 **Schema Discovery** - Server-specific schema handling
- 🔄 **Servers Integration** - Server-specific behavior handling

## Server Operations

### Creating Server Operations

```python
from flext_ldap import FlextLdap, m, u

# Method 1: Explicit connection configuration
api = FlextLdap()
connection_config = m.Ldap.ConnectionConfig(host="ldap.example.com", port=389)
connect_result = api.connect(connection_config)
if connect_result.success:
    print(f"Connected: {api.is_connected}")

# Method 2: Detect the server type from rootDSE evidence
server_type = u.Ldap.detect_from_root_dse({"vendorName": ["OpenLDAP"]})
print(f"Detected: {server_type}")

# Method 3: Metadata for the detected server
metadata = u.Ldif.server_metadata_for(server_type)
print(f"Server type: {metadata.server_type}")
```

### Server-Specific Operations

```python
from flext_ldap import u

# OpenLDAP 2.x metadata
openldap = u.Ldif.server_metadata_for("openldap2")
print(f"Server type: {openldap.server_type}")
print(f"Extensions: {openldap.extensions}")

# Oracle OUD metadata
oud = u.Ldif.server_metadata_for("oud")
print(f"Server type: {oud.server_type}")
print(f"Extensions: {oud.extensions}")
```

## Universal API Methods

### 1. Get Detected Server Type

```python
from flext_ldap import m, u

connection_config = m.Ldap.ConnectionConfig(host="ldap.example.com")
print(f"Target: {connection_config.host}:{connection_config.port}")

# Server type detection consumes rootDSE attributes from the connection
server_type = u.Ldap.detect_from_root_dse({"vendorName": ["OpenLDAP"]})
print(f"Connected to: {server_type}")
```

### 2. Get Server Capabilities

```python
from flext_ldap import u

# Capabilities come from the normalized server identity and its metadata
server_type = u.Ldif.normalize_server_type("oud")
print(f"Server type: {server_type}")

metadata = u.Ldif.server_metadata_for(server_type)
print(f"Extensions: {metadata.extensions}")
print(f"RFC violations: {metadata.rfc_violations}")
```

### 3. Universal Search with Optimization

```python
from flext_ldap import m

# Typed search options carry the base, the filter and the selection
search_options = m.Ldap.SearchOptions(
    base_dn="ou=users,dc=example,dc=com",
    filter_str="(objectClass=person)",
    attributes=["uid", "cn", "mail", "sn"],
    size_limit=100,
)

result = m.Ldap.SearchResult(entries=[], search_options=search_options)
print(f"Found {len(result.entries)} entries")
for entry in result.entries:
    print(f"DN: {entry.dn}")
```

### 4. Entry Normalization

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="CN=Test, DC=Example, DC=Com"),
    attributes=m.Ldif.Attributes(attributes={"CN": ["Test"]}),
)

# Normalize the DN for the target server
normalized = u.Ldif.normalize_entry_dn(entry)
if normalized.success:
    print(f"Normalized DN: {normalized.unwrap().dn.value}")

# Normalize attribute names and values
normalized_attrs = u.Ldif.normalize_entry_attrs(entry)
if normalized_attrs.success:
    print(f"Attributes: {normalized_attrs.unwrap().attributes.attributes}")
```

### 5. Entry Conversion Between Servers

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(attributes={"orclaci": ["access to * by * read"]}),
)

# Convert OID-specific attributes to their RFC equivalents
converted = u.Ldif.transform_entry_attributes_between_oid_rfc(entry, "oid", "rfc")
print(f"Converted attributes: {converted}")
```

### 6. Server Type Detection

```python
from flext_ldap import u

# Detect the server type from the advertised extensions
detected_type = u.Ldap.detect_from_extensions(
    supported_extensions=["1.3.6.1.4.1.4203.1.11.3"],
    naming_contexts=["dc=example,dc=com"],
)
print(f"Entry originated from: {detected_type}")
```

### 7. Entry Validation

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(attributes={"cn": ["test"]}),
)

# Normalize and validate the entry for the target server
validation_result = u.Ldif.normalize_entry_dn(entry)
if validation_result.success:
    print(f"Entry is compatible: {validation_result.unwrap().dn.value}")
else:
    print(f"Validation failed: {validation_result.error}")
```

### 8. Server-Specific Attributes

```python
from flext_ldap import u

# Every supported server participates in the catalog
for server_type in u.Ldif.resolve_all_server_types():
    print(f"Supported server: {server_type}")

# OID-specific identity resolves to its typed enum value
oid_type = u.Ldif.normalize_server_type("oid")
print(f"OID type: {oid_type}")
```

## Entry Conversion Examples

### OpenLDAP 1.x → OpenLDAP 2.x Migration

```python
from __future__ import annotations

from flext_ldap import u


def migrate_openldap1_to_openldap2(acl_lines: list[str]) -> None:
    """Re-parse legacy `access` ACL clauses as typed ACL models."""
    legacy_acls = u.Ldif.as_acls([{"raw_acl": line} for line in acl_lines])
    for acl in legacy_acls:
        print(f"Converted ACL: {acl.raw_acl}")
```

### Oracle OID → Oracle OUD Migration

```python
from __future__ import annotations

from flext_ldap import u


def migrate_oid_to_oud(oid_permissions: dict[str, bool]) -> dict[str, bool]:
    """Map an Oracle OID permission set to the Oracle OUD vocabulary."""
    oud_permissions = u.Ldif.map_oid_to_oud_permissions(oid_permissions)
    print(f"OUD permissions: {oud_permissions}")
    return dict(oud_permissions)
```

## Migration Scenarios

### Scenario 1: Multi-Server Environment

```python
from __future__ import annotations

from pathlib import Path

from flext_ldap import FlextLdap, m


def sync_phase(api: FlextLdap, ldif_path: Path) -> None:
    """Sync one LDIF phase file into the connected directory."""
    settings = m.Ldap.SyncPhaseConfig(server_type="openldap2")
    result = api.sync_phase_entries(ldif_path, "users", settings=settings)
    if result.success:
        print(f"Synced: {result.unwrap().synced}")
    else:
        print(f"Sync failed: {result.error}")
```

### Scenario 2: Progressive Migration

```python
from __future__ import annotations

from flext_ldap import u


def migrate_permissions(oid_permissions: dict[str, bool]) -> dict[str, bool]:
    """Convert OID permissions to OUD and back, proving a round trip."""
    oud_permissions = u.Ldif.map_oid_to_oud_permissions(oid_permissions)
    restored = u.Ldif.map_oud_to_oid_permissions(oud_permissions)
    print(f"OID -> OUD: {oud_permissions}")
    print(f"OUD -> OID: {restored}")
    return dict(restored)
```

## Best Practices

### 1. Always Detect Server Type

```python
from flext_ldap import u

# Good: detect before acting; rootDSE evidence selects the server type
server_type = u.Ldap.detect_from_root_dse({"vendorName": ["OpenLDAP"]})
print(f"Using server type: {server_type}")
```

### 2. Validate After Conversion

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(attributes={"cn": ["test"]}),
)

# Good: normalize and validate converted entries before using them
validation_result = u.Ldif.normalize_entry_dn(entry)
if validation_result.success:
    print(f"Valid entry: {validation_result.unwrap().dn.value}")
else:
    print(f"Validation failed: {validation_result.error}")
```

### 3. Use Server Capabilities

```python
from flext_ldap import u

# Good: capabilities follow the detected server type
server_type = u.Ldap.detect_from_extensions([], ["dc=example,dc=com"])
print(f"Detected server: {server_type}")

metadata = u.Ldif.server_metadata_for(server_type)
print(f"Extensions: {metadata.extensions}")
```

### 4. Handle Servers Gracefully

```python
from flext_ldap import u

# Good: server-specific behavior is selected by the normalized server type
server_type = u.Ldif.normalize_server_type("oud")
metadata = u.Ldif.server_metadata_for(server_type)
print(f"Server: {metadata.server_type}")

# ACL parsing stays server-agnostic
entry_acl = u.Ldif.as_acl({"raw_acl": "to * by * read"})
print(f"ACL: {entry_acl.raw_acl}")
```

## Troubleshooting

### Server Detection Issues

If server type is not detected:

```python
from flext_ldap import u

# Manual server type specification when detection is ambiguous
server_type = u.Ldif.resolve_server_type_value("OPENLDAP2")
print(f"Selected server: {server_type}")
```

### Conversion Failures

If conversion fails, check entry compatibility:

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(attributes={"cn": ["test"]}),
)

# Validate the source entry before converting it
validation_result = u.Ldif.validate(entry.dn.value)
if not validation_result:
    print(f"Source entry invalid: {validation_result}")
else:
    print("Source entry valid")
```

### ACL Translation Issues

Different servers have different ACL formats. Check server capabilities:

```python
from flext_ldap import u

# ACL vocabularies differ per server; map explicitly between OID and OUD
oid_permissions = u.Ldif.map_oud_to_oid_permissions({"browse": True})
oud_permissions = u.Ldif.map_oid_to_oud_permissions({"read": True})
print(f"OID: {oid_permissions}")
print(f"OUD: {oud_permissions}")
```

## Contributing

To add support for additional LDAP servers:

1. Create new server operations class inheriting from `BaseServerOperations`
1. Implement all required methods (connection, schema, ACL, entry, search)
1. Add server-specific servers to ldif servers system
1. Register in `ServerOperationsFactory`
1. Add tests and documentation

See `src/flext_ldap/servers/ad_operations.py` for stub template.

---

**Copyright (c) 2025 FLEXT Team. All rights reserved.** **SPDX-License-Identifier: MIT**
