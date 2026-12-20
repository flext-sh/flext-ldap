# ACL Management System

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [Overview](#overview)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
  - [Basic Usage](#basic-usage)
  - [Converting ACL Formats](#converting-acl-formats)
  - [Batch Conversion](#batch-conversion)
- [ACL Format Examples](#acl-format-examples)
  - [OpenLDAP Format](#openldap-format)
  - [Oracle Directory Format](#oracle-directory-format)
  - [ACI Format (389 DS / Apache DS)](#aci-format-389-ds-apache-ds)
- [Creating Custom ACLs](#creating-custom-acls)
  - [Using the Unified Model](#using-the-unified-model)
- [ACL Validation](#acl-validation)
- [Migration Scenarios](#migration-scenarios)
  - [Oracle to OpenLDAP Migration](#oracle-to-openldap-migration)
  - [OpenLDAP to 389 DS Migration](#openldap-to-389-ds-migration)
- [Advanced Features](#advanced-features)
  - [ACL with Conditions](#acl-with-conditions)
  - [Permission Mapping](#permission-mapping)
  - [Subject Types](#subject-types)
- [Error Handling](#error-handling)
- [Integration with FLEXT OUD Migration](#integration-with-flext-oud-migration)
- [Best Practices](#best-practices)
- [API Reference](#api-reference)
  - [ldap ACL Methods](#ldap-acl-methods)
  - [FlextLdapAclManager Methods](#flextldapaclmanager-methods)
- [See Also](#see-also)

<!-- TOC END -->

## Table of Contents

- [ACL Management System](#acl-management-system)
  - [Overview](#overview)
  - [Architecture](#architecture)
  - [Quick Start](#quick-start)
    - [Basic Usage](#basic-usage)
- [Initialize API](#initialize-api)
- [Parse an OpenLDAP ACL](#parse-an-openldap-acl)
  - [Converting ACL Formats](#converting-acl-formats)
- [Convert OpenLDAP to Oracle format](#convert-openldap-to-oracle-format)
  - [Batch Conversion](#batch-conversion)
- [Convert multiple ACLs at once](#convert-multiple-acls-at-once)
  - [ACL Format Examples](#acl-format-examples)
    - [OpenLDAP Format](#openldap-format)
- [Simple attribute ACL](#simple-attribute-acl)
- [DN-based ACL](#dn-based-acl)
- [Multiple attributes](#multiple-attributes)
  - [Oracle Directory Format](#oracle-directory-format)
- [Attribute ACL](#attribute-acl)
- [Entry-level ACL](#entry-level-acl)
- [Multiple attributes](#multiple-attributes)
  - [ACI Format (389 DS / Apache DS)](#aci-format-389-ds--apache-ds)
- [Simple ACI](#simple-aci)
- [Deny ACL](#deny-acl)
- [Group-based ACI](#group-based-aci)
  - [Creating Custom ACLs](#creating-custom-acls)
    - [Using the Unified Model](#using-the-unified-model)
- [Create ACL components](#create-acl-components)
- [Create unified ACL](#create-unified-acl)
- [Convert to any format](#convert-to-any-format)
  - [ACL Validation](#acl-validation)
- [Validate ACL syntax](#validate-acl-syntax)
  - [Migration Scenarios](#migration-scenarios)
    - [Oracle to OpenLDAP Migration](#oracle-to-openldap-migration)
- [Parse Oracle ACLs from existing directory](#parse-oracle-acls-from-existing-directory)
- [Convert to OpenLDAP format](#convert-to-openldap-format)
  - [OpenLDAP to 389 DS Migration](#openldap-to-389-ds-migration)
- [Parse OpenLDAP slapd.conf ACLs](#parse-openldap-slapdconf-acls)
- [Convert to ACI format for 389 DS](#convert-to-aci-format-for-389-ds)
  - [Advanced Features](#advanced-features)
    - [ACL with Conditions](#acl-with-conditions)
- [Create ACL with time and IP restrictions](#create-acl-with-time-and-ip-restrictions)
  - [Permission Mapping](#permission-mapping)
- [Standard permissions across formats](#standard-permissions-across-formats)
  - [Subject Types](#subject-types)
- [Different subject types](#different-subject-types)
  - [Error Handling](#error-handling)
- [All operations return r for safe error handling](#all-operations-return-flextresult-for-safe-error-handling)
  - [Integration with FLEXT OUD Migration](#integration-with-flext-oud-migration)
- [Example: Convert Oracle OUD ACLs to OpenLDAP format](#example-convert-oracle-oud-acls-to-openldap-format)
- [Read Oracle ACLs from OUD](#read-oracle-acls-from-oud)
- [Convert each ACL](#convert-each-acl)
- [Write to OpenLDAP configuration](#write-to-openldap-configuration)
  - [Best Practices](#best-practices)
  - [API Reference](#api-reference)
    - [ldap ACL Methods](#flextldap-acl-methods)
    - [FlextLdapAclManager Methods](#flextldapaclmanager-methods)
  - [See Also](#see-also)

## Overview

The FLEXT LDAP ACL Management system provides comprehensive ACL (Access Control List)
management capabilities across different LDAP server types including:

- **OpenLDAP** - `access to` syntax
- **Oracle Directory** - `orclaci` format
- **389 DS / Apache DS** - ACI (Access Control Instruction) format
- **Active Directory** - SDDL (future support)

## Architecture

The ACL system follows Clean Architecture principles with:

1. **Unified ACL Model** - Intermediate representation for all ACL formats
1. **Format-specific Parsers** - Parse ACLs from different LDAP servers
1. **Bidirectional Converters** - Convert between any supported formats
1. **AclManager** - Orchestration layer for ACL operations

## Quick Start

### Basic Usage

```python
from flext_ldap import m

# Build the unified ACL model from an OpenLDAP ACL
openldap_acl = "access to attrs=userPassword by self write"
unified_acl = m.Ldif.Acl(
    name="Allow self password write",
    raw_acl=openldap_acl,
    target=m.Ldif.AclTarget(
        target_dn="ou=users,dc=example,dc=com", attributes=["userPassword"]
    ),
    subject=m.Ldif.AclSubject(subject_type="self", subject_value="self"),
    permissions=m.Ldif.AclPermissions(self_write=True),
)

print(f"Parsed ACL: {unified_acl.name}")
```

### Converting ACL Formats

```python
from flext_ldap import c, u

# Extract permissions and target from an ACI (389 DS / Apache DS)
aci_content = (
    '(version 3.0; acl "users read"; allow (read) userdn="ldap:///anyone";)'
)
permissions = u.extract_permissions(aci_content, c.Ldif.ACL_ALLOW_DENY_PATTERN)
target_clause = u.build_aci_target_clause(
    ["mail"], target_dn="ou=users,dc=example,dc=com"
)

print(f"ACI permissions: {permissions}")
print(f"ACI target: {target_clause}")
```

### Batch Conversion

```python
from flext_ldap import u

# Convert several ACL records at once into the unified model
acl_records = [
    {
        "name": "Self write",
        "raw_acl": "access to attrs=cn by self write",
        "target": {"target_dn": "dc=example,dc=com", "attributes": ["cn"]},
        "subject": {"subject_type": "self", "subject_value": "self"},
        "permissions": {"self_write": True},
    },
    {
        "name": "Users read",
        "raw_acl": "access to attrs=mail by users read",
        "target": {"target_dn": "dc=example,dc=com", "attributes": ["mail"]},
        "subject": {"subject_type": "group", "subject_value": "users"},
        "permissions": {"read": True},
    },
]

for acl in u.as_acls(acl_records):
    print(f"Converted: {acl.name}")
```

## ACL Format Examples

### OpenLDAP Format

```text
# Simple attribute ACL
"""access to attrs=userPassword by self write."""

# DN-based ACL
'access to dn.exact="ou=users,dc=example,dc=com" by users read'

# Multiple attributes
"access to attrs=cn,sn,mail by authenticated read"
```

### Oracle Directory Format

```text
# Attribute ACL
"""access to attr=(userPassword) by group="cn=admins" (write)."""

# Entry-level ACL
'access to entry by user="cn=admin" (read,write,delete)'

# Multiple attributes
'access to attr=(cn, sn, mail) by group="cn=users" (read)'
```

### ACI Format (389 DS / Apache DS)

```text
# Simple ACI
"""(target="ldap:///ou=users,dc=example,dc=com")."""

'(version 3.0; acl "User Read"; allow (read) userdn="ldap:///anyone";)'

# Deny ACL
'(target="ldap:///dc=example,dc=com")(version 3.0; acl "Deny Delete"; deny (delete) userdn="ldap:///anyone";)'

# Group-based ACI
'(target="ldap:///ou=data,dc=example,dc=com")'
'(version 3.0; acl "Admin Access"; allow (read, write)'
'groupdn="ldap:///cn=admins,ou=groups,dc=example,dc=com";)'
```

## Creating Custom ACLs

### Using the Unified Model

```python
from flext_ldap import m

# Create ACL components
target = m.Ldif.AclTarget(
    target_dn="ou=users,dc=example,dc=com", attributes=["userPassword"]
)
subject = m.Ldif.AclSubject(subject_type="self", subject_value="self")
permissions = m.Ldif.AclPermissions(self_write=True)

# Create the unified ACL
unified_acl = m.Ldif.Acl(
    name="Allow self password write",
    target=target,
    subject=subject,
    permissions=permissions,
    raw_acl="access to attrs=userPassword by self write",
)

print(unified_acl.model_dump())
```

## ACL Validation

```python
from flext_ldap import u

# Validate an ACI line
acl_line = (
    'aci: (version 3.0; acl "test"; allow (read) userdn="ldap:///anyone";)'
)
valid, content = u.validate_aci_format(acl_line)

if valid:
    print(f"ACL syntax is valid: {content}")
else:
    print(f"Invalid ACL: {content}")
```

## Migration Scenarios

### Oracle to OpenLDAP Migration

```python
from flext_ldap import m

# Represent parsed Oracle ACLs with the unified model
oracle_acls = [
    'access to attr=(cn, sn) by group="cn=users" (read)',
    'access to attr=(userPassword) by group="cn=admins" (write)',
]

for oracle_acl in oracle_acls:
    unified_acl = m.Ldif.Acl(
        name="Migrated Oracle ACL",
        raw_acl=oracle_acl,
        target=m.Ldif.AclTarget(
            target_dn="dc=example,dc=com", attributes=["cn", "sn"]
        ),
        subject=m.Ldif.AclSubject(subject_type="group", subject_value="cn=users"),
        permissions=m.Ldif.AclPermissions(read=True),
    )
    print(f"OpenLDAP ACL: {unified_acl.raw_acl}")
```

### OpenLDAP to 389 DS Migration

```python
from flext_ldap import m, u

# Build 389 DS ACI pieces from OpenLDAP ACLs
openldap_acls = [
    "access to attrs=userPassword by self write by anonymous auth",
    'access to dn.exact="ou=users,dc=example,dc=com" by users read',
]

for acl in openldap_acls:
    unified_acl = m.Ldif.Acl(
        name="Migrated OpenLDAP ACL",
        raw_acl=acl,
        target=m.Ldif.AclTarget(
            target_dn="dc=example,dc=com", attributes=["userPassword"]
        ),
        permissions=m.Ldif.AclPermissions(self_write=True, auth=True),
    )
    target_clause = u.build_aci_target_clause(
        unified_acl.target.attributes if unified_acl.target else None
    )
    print(f"389 DS ACI: {target_clause}")
```

## Advanced Features

### ACL with Conditions

```python
from flext_ldap import m

# Server-specific restrictions stay in the raw ACL text
restricted_acl = m.Ldif.Acl(
    name="Time and IP restricted access",
    raw_acl="access to attrs=userPassword by self write time>=09:00",
    target=m.Ldif.AclTarget(
        target_dn="dc=example,dc=com", attributes=["userPassword"]
    ),
    subject=m.Ldif.AclSubject(subject_type="self", subject_value="self"),
    permissions=m.Ldif.AclPermissions(self_write=True),
)

print(restricted_acl.raw_acl)
```

### Permission Mapping

```python
from flext_ldap import m

# Standard permissions carried by the unified ACL model
permissions = m.Ldif.AclPermissions(
    read=True,
    write=True,
    add=True,
    delete=True,
    search=True,
    compare=True,
    auth=True,
)

print(permissions.model_dump())
```

### Subject Types

```python
from flext_ldap import c

# Subject types understood by the unified ACL model
for subject_type in c.Ldif.AclSubjectType:
    print(subject_type.value)
```

## Error Handling

```python
from flext_ldap import ldap, m

# Every LDAP operation returns a Result for safe error handling
result = ldap.search(m.Ldap.SearchOptions(base_dn="dc=example,dc=com"))

if result.failure:
    print(f"Error: {result.error}")
else:
    search_result = result.unwrap()
    print(f"Entries: {len(search_result.entries)}")
```

## Integration with FLEXT OUD Migration

```python
from flext_ldap import ldap, m


def read_oracle_acls() -> list[str]:
    """Read orclaci values from the OUD directory."""
    result = ldap.search(
        m.Ldap.SearchOptions(base_dn="dc=example,dc=com", attributes=["orclaci"])
    )
    if result.failure:
        return []
    return [
        value
        for entry in result.unwrap().entries
        if entry.attributes is not None
        for value in entry.attributes.attributes.get("orclaci", [])
    ]


def write_openldap_acls(acls: list[str]) -> None:
    """Write olcAccess values to the OpenLDAP configuration."""
    for acl in acls:
        print(acl)


write_openldap_acls(read_oracle_acls())
```

## Best Practices

1. **Always validate ACL syntax** before applying to production directory
1. **Test conversions** with sample ACLs before bulk migration
1. **Review conversion warnings** to understand potential feature loss
1. **Use unified model** for complex ACL manipulation
1. **Batch operations** for better performance with multiple ACLs

## API Reference

### ldap ACL Methods

- `parse(acl_string, format_type)` - Parse ACL to unified model
- `convert_acl(acl_string, source_format, target_format)` - Convert ACL between formats
- `batch_convert_acls(acl_list, source_format, target_format)` - Batch conversion
- `validate_acl_syntax(acl_string, format_type)` - Validate ACL syntax

### FlextLdapAclManager Methods

- `parse()` - Parse ACL to unified format
- `convert_acl()` - Convert between formats
- `batch_convert()` - Batch conversion
- `validate_acl_syntax()` - Syntax validation
- `create_unified_acl()` - Create from components

## See Also

- [FLEXT LDAP API Documentation](README.md)
- [Server Operations Guide](server-operations.md)
- [Clean Architecture Patterns](../architecture.md)
