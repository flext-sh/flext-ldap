# Server-Specific Operations Guide

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [](#_1)
- [🎯 Overview](#overview)
  - [Available Implementations](#available-implementations)
- [](#_2)
- [📦 Importing Server Operations](#importing-server-operations)
- [](#_3)
- [🔧 OpenLDAP 2.x Operations](#openldap-2x-operations)
  - [Features](#features)
  - [Basic Usage](#basic-usage)
  - [ACL Operations](#acl-operations)
  - [Entry Operations](#entry-operations)
  - [Paged Search](#paged-search)
- [](#_4)
- [🔧 OpenLDAP 1.x Operations](#openldap-1x-operations)
  - [Features](#features_1)
  - [Key Differences](#key-differences)
- [](#_5)
- [🔧 Oracle OID Operations](#oracle-oid-operations)
  - [Features](#features_2)
  - [Basic Usage](#basic-usage_1)
  - [Oracle OID ACLs](#oracle-oid-acls)
  - [Oracle-Specific Features](#oracle-specific-features)
- [](#_6)
- [🔧 Oracle OUD Operations](#oracle-oud-operations)
  - [Features](#features_3)
  - [Basic Usage](#basic-usage_2)
  - [ds-privilege-name ACLs](#ds-privilege-name-acls)
  - [OUD-Specific Features](#oud-specific-features)
- [](#_7)
- [🔧 Active Directory Operations (Planned)](#active-directory-operations-planned)
  - [Status](#status)
  - [Planned Features](#planned-features)
  - [Current Usage](#current-usage)
  - [Contributing AD Implementation](#contributing-ad-implementation)
- [](#_8)
- [🔧 Generic Server Operations](#generic-server-operations)
  - [Purpose](#purpose)
  - [Features](#features_4)
  - [Usage](#usage)
  - [Limitations](#limitations)
- [](#_9)
- [🔄 Entry Adapter Integration](#entry-adapter-integration)
- [](#_10)
- [🔍 Servers Detection](#servers-detection)
- [](#_11)
- [📊 Server Comparison](#server-comparison)
  - [Connection Features](#connection-features)
  - [Schema Operations](#schema-operations)
  - [ACL Features](#acl-features)
  - [Search Features](#search-features)
- [](#_12)
- [🎯 Best Practices](#best-practices)
  - [1. Use Server Detection](#1-use-server-detection)
  - [2. Handle Errors Explicitly](#2-handle-errors-explicitly)
  - [3. Use Entry Adapter](#3-use-entry-adapter)
  - [4. Server-Specific Normalization](#4-server-specific-normalization)
  - [5. Connection Management](#5-connection-management)
- [](#_13)
- [🔧 Troubleshooting](#troubleshooting)
  - [Common Issues](#common-issues)
- [](#_14)
- [📚 Additional Resources](#additional-resources)
- [](#_15)

<!-- TOC END -->

## Table of Contents

- Server-Specific Operations Guide
  - 🎯 Overview
    - **Available Implementations**
  - 📦 Importing Server Operations
- Import specific server operations
- Import supporting components
  - 🔧 OpenLDAP 2.x Operations
    - **Features**
    - **Basic Usage**
- Initialize operations
- Connection
- Schema discovery
  - **ACL Operations**
- Get ACLs from cn=settings entry
- Set ACLs
  - **Entry Operations**
- Create entry
- Add entry
- Modify entry
- Delete entry
  - **Paged Search**
- Large result set with paging
  - 🔧 OpenLDAP 1.x Operations
    - **Features**
    - **Key Differences**
- ACL attribute is different
- ACL format is legacy syntax
- access to `what` by `who` `access`
  - 🔧 Oracle OID Operations
    - **Features**
    - **Basic Usage**
- Connection to Oracle OID
- Schema discovery (Oracle-specific)
  - **Oracle OID ACLs**
- Get orclaci ACLs
- Set orclaci ACLs
  - **Oracle-Specific Features**
- Get OID defaults
- Bind mechanisms
- Returns: ["SIMPLE", "SASL/EXTERNAL", "SASL/DIGEST-MD5"]
  - 🔧 Oracle OUD Operations
    - **Features**
    - **Basic Usage**
- Connection to Oracle OUD
- Schema discovery
  - **ds-privilege-name ACLs**
- Get ds-privilege-name ACLs
- Set ds-privilege-name ACLs
  - **OUD-Specific Features**
- Extended SASL mechanisms
- Returns: ["SIMPLE", "SASL/EXTERNAL", "SASL/DIGEST-MD5", "SASL/GSSAPI", "SASL/PLAIN"]
- Schema location
- VLV and paged results
  - 🔧 Active Directory Operations (Planned)
    - **Status**
    - **Planned Features**
    - **Current Usage**
- Catalogued server identity
- Basic info available
  - **Contributing AD Implementation**
  - 🔧 Generic Server Operations
    - **Purpose**
    - **Features**
    - **Usage**
- Works with any RFC-compliant LDAP server
- Basic schema discovery
- Basic entry operations (should work on any server)
- Paged search (if supported by server)
  - **Limitations**
  - 🔄 Entry Adapter Integration
- Search and convert to ldif
- Create ldif entry and convert to ldap3
  - 🔍 Servers Detection
- Detect server type from entries
- Automatic server operations selection
  - 📊 Server Comparison
    - **Connection Features**
    - **Schema Operations**
    - **ACL Features**
    - **Search Features**
  - 🎯 Best Practices
    - **1. Use Server Detection**
    - **2. Handle Errors Explicitly**
    - **3. Use Entry Adapter**
- ldap3 → ldif
- ldif → ldap3
  - **4. Server-Specific Normalization**
  - **5. Connection Management**
- Create connection
  - 🔧 Troubleshooting
    - **Common Issues**
- Check if server is properly connected
- Check schema DN
- Verify ACL attribute for server
- Check permissions
- ACL operations typically require admin privileges
- Reduce page size
- Check entry normalization
- Verify required object classes and attributes
  - 📚 Additional Resources

**Complete guide to using server-specific LDAP operations in flext-ldap**

This document provides detailed information about server-specific implementations, their
capabilities, and usage patterns.

**Version**: 0.9.9 | **Test Coverage**: 35% | **Phase 2**: ✅ Complete **Architecture**:
Clean Architecture + DDD + Railway-oriented programming

##

## 🎯 Overview

FLEXT-LDAP provides complete, server-specific implementations for major LDAP servers
with automatic servers handling and ldif integration.

### **Available Implementations**

Server: **OpenLDAP 2.x** - Status: 🟢 Complete - ACL Attribute: olcAccess - Schema DN:
cn=subschema - Lines: 525 - Version Support: 2.4+ Server: **OpenLDAP 1.x** - Status: 🟢
Complete - ACL Attribute: access - Schema DN: cn=subschema - Lines: 102 - Version
Support: 1.x (legacy) Server: **Oracle OID** - Status: 🟢 Complete - ACL Attribute:
orclaci - Schema DN: cn=subschemasubentry - Lines: 361 - Version Support: 11g+ Server:
**Oracle OUD** - Status: 🟢 Complete - ACL Attribute: ds-privilege-name - Schema DN:
cn=schema - Lines: 373 - Version Support: 11g+ Server: **Active Directory** - Status: 🟡
Stub - ACL Attribute: nTSecurityDescriptor - Schema DN: cn=schema,cn=configuration -
Lines: 250 - Version Support: Future Server: **Generic** - Status: 🟢 Complete - ACL
Attribute: aci - Schema DN: cn=subschema - Lines: 310 - Version Support: RFC 4510

##

## 📦 Importing Server Operations

```python
from flext_ldap import FlextLdap, ldap, m, u

# Server operations run through the FlextLdap facade
api: FlextLdap = ldap
connection_config = m.Ldap.ConnectionConfig(host="ldap.example.com")

# Server metadata describes each supported LDAP server
metadata = u.Ldif.server_metadata_for("openldap2")
print(f"Server type: {metadata.server_type}")
```

##

## 🔧 OpenLDAP 2.x Operations

### **Features**

- **cn=settings** dynamic configuration
- **olcAccess** ACL syntax
- Paged results and VLV support
- Full schema discovery
- START_TLS support

### **Basic Usage**

```python
import os

from flext_ldap import FlextLdap, m

connection_config = m.Ldap.ConnectionConfig(
    host="openldap-server",
    port=389,
    bind_dn="cn=admin,dc=example,dc=com",
    bind_password=os.environ["LDAP_BIND_PASSWORD"],
)

api = FlextLdap()
connect_result = api.connect(connection_config)
if connect_result.success:
    print(f"Connected: {api.is_connected}")
else:
    print(f"Connection failed: {connect_result.error}")
```

### **ACL Operations**

```python
from flext_ldap import u

# OpenLDAP 2.x ACLs are raw clauses in the olcAccess attribute
raw_acls = [
    '{0}to * by dn="cn=admin,dc=example,dc=com" write',
    "{1}to * by self write by anonymous auth",
]

# Parse the raw clauses into typed ACL models
acls = u.Ldif.as_acls([{"raw_acl": raw} for raw in raw_acls])
for acl in acls:
    print(f"ACL: {acl.raw_acl}")
```

### **Entry Operations**

```python
from flext_ldap import m, u

# Build a typed LDIF entry
entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(
        attributes={
            "objectClass": ["person", "organizationalPerson"],
            "cn": ["test"],
            "sn": ["Test User"],
            "mail": ["test@example.com"],
        },
    ),
)

# Validate the entry through the public owner before sending it to a server
normalized = u.Ldif.as_entry(entry)
print(f"DN: {normalized.dn.value}")
print(f"Attributes: {normalized.attributes.attributes}")
```

### **Paged Search**

```python
from flext_ldap import m

# Typed search options carry the paging bound (size_limit) and the selection
search_options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(objectClass=person)",
    attributes=["cn", "mail", "sn"],
    size_limit=100,
)

search_result = m.Ldap.SearchResult(entries=[], search_options=search_options)
print(f"Page size: {search_result.search_options.size_limit}")
for entry in search_result.entries:
    print(f"DN: {entry.dn}")
    print(f"Attributes: {entry.attributes}")
```

##

## 🔧 OpenLDAP 1.x Operations

### **Features**

- **slapd.conf** static configuration
- **access** ACL syntax (legacy)
- Inherits most functionality from OpenLDAP 2.x
- Limited VLV support

### **Key Differences**

```python
from flext_ldap import u

# OpenLDAP 1.x keeps the legacy `access` ACL attribute and syntax
metadata = u.Ldif.server_metadata_for("openldap1")
print(f"Server type: {metadata.server_type}")

# access to <what> by <who> <access>
legacy_acl = u.Ldif.as_acl({
    "raw_acl": 'access to * by dn="cn=admin,dc=example,dc=com" write'
})
print(f"Legacy ACL: {legacy_acl.raw_acl}")
```

**Note**: OpenLDAP 1.x extends OpenLDAP 2.x operations, only overriding ACL-related
methods for the legacy syntax.

##

## 🔧 Oracle OID Operations

### **Features**

- **orclaci** ACL syntax
- **cn=subschemasubentry** schema location
- Oracle-specific object classes (orclUserV2, orclContainer)
- VLV support
- Full replication support

### **Basic Usage**

```python
from flext_ldap import m, u

connection_config = m.Ldap.ConnectionConfig(
    host="oid-server",
    port=389,
    bind_dn="cn=admin,dc=example,dc=com",
)

# Oracle OID metadata registers its server type and extensions
metadata = u.Ldif.server_metadata_for("oid")
print(f"Server type: {metadata.server_type}")
print(f"Extensions: {metadata.extensions}")
```

### **Oracle OID ACLs**

```python
from flext_ldap import u

# Oracle OID stores ACLs in the orclaci attribute
oid_acl = u.Ldif.as_acl({
    "raw_acl": 'access to entry by group="cn=admins" (browse,search,read)'
})
print(f"OID ACL: {oid_acl.raw_acl}")

# OID and OUD permission vocabularies map through the public owner
oud_permissions = u.Ldif.map_oid_to_oud_permissions({"browse": True, "search": True})
print(f"OUD permissions: {oud_permissions}")
```

### **Oracle-Specific Features**

```python
from flext_ldap import u

# Oracle OID is one entry of the supported server catalog
server_types = u.Ldif.resolve_all_server_types()
print(f"Supported servers: {server_types}")

# The normalized enum value is the typed server identity
oid_type = u.Ldif.normalize_server_type("oid")
print(f"Normalized: {oid_type}")
```

##

## 🔧 Oracle OUD Operations

### **Features**

- **ds-privilege-name** ACL attribute
- **cn=schema** schema location
- Based on 389 Directory Server
- Extended SASL support (GSSAPI, PLAIN)
- Full enterprise features

### **Basic Usage**

```python
from flext_ldap import m, u

connection_config = m.Ldap.ConnectionConfig(
    host="oud-server",
    port=389,
    bind_dn="cn=Directory Manager",
)

metadata = u.Ldif.server_metadata_for("oud")
print(f"Server type: {metadata.server_type}")
print(f"Extensions: {metadata.extensions}")
```

### **ds-privilege-name ACLs**

```python
from flext_ldap import u

# Oracle OUD ACLs are ds-privilege-name statements
privileges = ["bypass-acl", "settings-read", "password-reset"]
for privilege in privileges:
    acl = u.Ldif.as_acl({"raw_acl": privilege})
    print(f"OUD ACL: {acl.raw_acl}")

# OUD permissions map back to the OID vocabulary
print(u.Ldif.map_oud_to_oid_permissions({"browse": True, "search": True}))
```

### **OUD-Specific Features**

```python
from flext_ldap import u

# OUD is based on 389 Directory Server; metadata carries its extensions
metadata = u.Ldif.server_metadata_for("oud")
print(f"Server type: {metadata.server_type}")
print(f"Extensions: {metadata.extensions}")

# Oracle server identities normalize to their typed enum values
print(u.Ldif.normalize_server_type("OUD"))
```

##

## 🔧 Active Directory Operations (Planned)

### **Status**

Active Directory support is planned but not implemented. Validate any contribution
against a real Active Directory server: no test double, mock or patched client stands in
for the server.

### **Planned Features**

- **nTSecurityDescriptor** ACLs (Windows Security Descriptor format)
- **cn=schema,cn=configuration** schema location
- GUID-based DNs
- Global Catalog support
- SASL/GSSAPI authentication

### **Current Usage**

```python
from flext_ldap import u

# Active Directory is catalogued with its own typed identity
metadata = u.Ldif.server_metadata_for("ad")
print(f"Server type: {metadata.server_type}")
print(f"Extensions: {metadata.extensions}")

# The catalog lists every supported server type
print(f"Supported servers: {u.Ldif.resolve_all_server_types()}")
```

### **Contributing AD Implementation**

If you want to contribute Active Directory support:

1. Implement schema discovery with AD schema format
1. Implement nTSecurityDescriptor parsing and formatting
1. Handle GUID-based DNs
1. Implement AD-specific entry normalization
1. Add Global Catalog support

See `src/flext_ldap/api.py` for the public facade and exercise the implementation
against a real Active Directory server before proposing it.

##

## 🔧 Generic Server Operations

### **Purpose**

RFC-compliant fallback for unknown or unimplemented LDAP servers. Provides basic
operations that should work with any RFC 4510-compliant server.

### **Features**

- **aci** attribute (generic format)
- **cn=subschema** schema location (RFC 4512)
- Basic LDAP operations
- Conservative defaults
- Paged search support

### **Usage**

```python
from flext_ldap import FlextLdap, m, u

connection_config = m.Ldap.ConnectionConfig(
    host="unknown-ldap-server",
    port=389,
    bind_dn="cn=admin,dc=example,dc=com",
)

api = FlextLdap()
connect_result = api.connect(connection_config)
if connect_result.success:
    print(f"Connected: {api.is_connected}")

# Detection falls back to the RFC server type when no vendor marker matches
server_type = u.Ldap.detect_from_extensions([], ["dc=example,dc=com"])
print(f"Server type: {server_type}")

# Basic search options work on any RFC 4510-compliant server
search_options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(objectClass=*)",
    size_limit=100,
)
print(f"Search base: {search_options.base_dn}")
```

### **Limitations**

- ACL operations return minimal support
- Schema discovery provides basic info only
- No server-specific optimizations
- Conservative capability detection

##

## 🔄 Entry Adapter Integration

All server operations integrate with the Entry Adapter for ldap3 ↔ ldif conversion:

```python
from flext_ldap import m, u

# Convert a raw search entry to the typed LDIF entry
ldif_result = u.Ldap.search_entry_to_ldif_entry({
    "dn": "cn=test,dc=example,dc=com",
    "cn": ["test"],
    "objectClass": ["person"],
})
if ldif_result.success:
    ldif_entry = ldif_result.unwrap()
    print(f"DN: {ldif_entry.dn.value}")
    print(f"Attributes: {ldif_entry.attributes.attributes}")

# Validate any entry through the public owner
entry = u.Ldif.as_entry(
    m.Ldif.Entry(
        dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
        attributes=m.Ldif.Attributes(attributes={"cn": ["test"]}),
    )
)
print(f"Validated DN: {u.Ldap.dn_str(entry)}")
```

##

## 🔍 Servers Detection

Server type detection using ldif servers:

```python
from flext_ldap import u

# Detect the server type from rootDSE facts
server_type = u.Ldap.detect_server_type(
    vendor_name="OpenLDAP",
    vendor_version="2.4",
    naming_contexts=["dc=example,dc=com"],
    supported_extensions=[],
)
print(f"Detected server: {server_type}")

# Metadata follows the detected type
metadata = u.Ldif.server_metadata_for(server_type)
print(f"Server type: {metadata.server_type}")
```

##

## 📊 Server Comparison

### **Connection Features**

Feature: Default Port - OpenLDAP 2.x: 389/636 - OpenLDAP 1.x: 389/636 - Oracle OID:
389/636 - Oracle OUD: 389/636 - AD: 389/636 - Generic: 389/636 Feature: START_TLS -
OpenLDAP 2.x: ✅ Yes - OpenLDAP 1.x: ✅ Yes - Oracle OID: ✅ Yes - Oracle OUD: ✅ Yes -
AD: ❌ No - Generic: ✅ Yes Feature: SIMPLE Auth - OpenLDAP 2.x: ✅ Yes - OpenLDAP 1.x:
✅ Yes - Oracle OID: ✅ Yes - Oracle OUD: ✅ Yes - AD: ✅ Yes - Generic: ✅ Yes Feature:
SASL/EXTERNAL - OpenLDAP 2.x: ✅ Yes - OpenLDAP 1.x: ❌ No - Oracle OID: ✅ Yes - Oracle
OUD: ✅ Yes - AD: ❌ No - Generic: ❌ No Feature: SASL/GSSAPI - OpenLDAP 2.x: ❌ No -
OpenLDAP 1.x: ❌ No - Oracle OID: ❌ No - Oracle OUD: ✅ Yes - AD: ✅ Yes - Generic: ❌
No

### **Schema Operations**

Feature: Schema DN - OpenLDAP 2.x: cn=subschema - OpenLDAP 1.x: cn=subschema - Oracle
OID: cn=subschemasubentry - Oracle OUD: cn=schema - AD: cn=schema,cn=settings - Generic:
cn=subschema Feature: Object Classes - OpenLDAP 2.x: ✅ Full - OpenLDAP 1.x: ✅ Full -
Oracle OID: ✅ Full - Oracle OUD: ✅ Full - AD: 🟡 Stub - Generic: ⚠️ Basic Feature:
Attribute Types - OpenLDAP 2.x: ✅ Full - OpenLDAP 1.x: ✅ Full - Oracle OID: ✅ Full -
Oracle OUD: ✅ Full - AD: 🟡 Stub - Generic: ⚠️ Basic Feature: Syntaxes - OpenLDAP 2.x:
✅ Yes - OpenLDAP 1.x: ✅ Yes - Oracle OID: ❌ No - Oracle OUD: ✅ Yes - AD: 🟡 Stub -
Generic: ❌ No Feature: Matching Rules - OpenLDAP 2.x: ✅ Yes - OpenLDAP 1.x: ❌ No -
Oracle OID: ❌ No - Oracle OUD: ❌ No - AD: 🟡 Stub - Generic: ❌ No

### **ACL Features**

Feature: ACL Attribute - OpenLDAP 2.x: olcAccess - OpenLDAP 1.x: access - Oracle OID:
orclaci - Oracle OUD: ds-privilege-name - AD: nTSecurityDescriptor - Generic: aci
Feature: Get ACLs - OpenLDAP 2.x: ✅ Full - OpenLDAP 1.x: ✅ Full - Oracle OID: ✅
Full - Oracle OUD: ✅ Full - AD: 🟡 Stub - Generic: ⚠️ Limited Feature: Set ACLs -
OpenLDAP 2.x: ✅ Full - OpenLDAP 1.x: ✅ Full - Oracle OID: ✅ Full - Oracle OUD: ✅
Full - AD: 🟡 Stub - Generic: ❌ No Feature: Parse ACL - OpenLDAP 2.x: ✅ Full -
OpenLDAP 1.x: ✅ Full - Oracle OID: ⚠️ Basic - Oracle OUD: ⚠️ Basic - AD: 🟡 Stub -
Generic: ⚠️ Basic Feature: Format ACL - OpenLDAP 2.x: ✅ Full - OpenLDAP 1.x: ✅ Full -
Oracle OID: ⚠️ Basic - Oracle OUD: ⚠️ Basic - AD: 🟡 Stub - Generic: ⚠️ Basic

### **Search Features**

Feature: Paged Results - OpenLDAP 2.x: ✅ Yes - OpenLDAP 1.x: ✅ Yes - Oracle OID: ✅
Yes - Oracle OUD: ✅ Yes - AD: ✅ Yes - Generic: ✅ Yes Feature: VLV - OpenLDAP 2.x: ✅
Yes - OpenLDAP 1.x: ⚠️ Limited - Oracle OID: ✅ Yes - Oracle OUD: ✅ Yes - AD: ❌ No -
Generic: ❌ No Feature: Max Page Size - OpenLDAP 2.x: 1000 - OpenLDAP 1.x: 1000 - Oracle
OID: 5000 - Oracle OUD: 1000 - AD: 1000 - Generic: 1000

##

## 🎯 Best Practices

### **1. Use Server Detection**

Always detect the server type for optimal operations:

```python
from flext_ldap import u

# Always detect the server type before selecting behavior
server_type = u.Ldap.detect_from_root_dse({"vendorName": ["OpenLDAP"]})
print(f"Detected server: {server_type}")
```

### **2. Handle Errors Explicitly**

All operations return `r` - always check for failures:

```python
from flext_ldap import r

result = r.fail("Bind rejected by the server")
if result.failure:
    print(f"Operation failed: {result.error}")
else:
    print("Operation succeeded")
```

### **3. Use Entry Adapter**

Always use the Entry Adapter for conversions:

```python
from flext_ldap import m, u

entry = u.Ldif.as_entry(
    m.Ldif.Entry(
        dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
        attributes=m.Ldif.Attributes(attributes={"cn": ["test"]}),
    )
)
print(f"DN: {u.Ldap.dn_str(entry)}")
```

### **4. Server-Specific Normalization**

Each server may require specific entry normalization:

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="CN=Test, DC=Example, DC=Com"),
    attributes=m.Ldif.Attributes(attributes={"CN": ["Test"]}),
)

norm_result = u.Ldif.normalize_entry_dn(entry)
if norm_result.success:
    normalized_entry = norm_result.unwrap()
    print(f"Normalized DN: {normalized_entry.dn.value}")
```

### **5. Connection Management**

Proper connection lifecycle:

```python
import os

from flext_ldap import FlextLdap, m

connection_config = m.Ldap.ConnectionConfig(
    host="ldap.example.com",
    bind_dn="cn=admin,dc=example,dc=com",
    bind_password=os.environ["LDAP_BIND_PASSWORD"],
)

with FlextLdap() as api:
    connect_result = api.connect(connection_config)
    if connect_result.success:
        print(f"Connected: {api.is_connected}")
# The context manager disconnects on exit
```

##

## 🔧 Troubleshooting

### **Common Issues**

**Schema Discovery Fails**:

```python
from flext_ldap import u

# Check the connection target before schema discovery
server = u.Ldap.create_server_from_url("ldap://openldap-server:389")
print(f"Server host: {server.host}")

# Root DSE evidence identifies the server when metadata is unknown
server_type = u.Ldap.detect_from_root_dse({"vendorName": ["OpenLDAP"]})
print(f"Detected: {server_type}")
```

**ACL Operations Not Working**:

```python
from flext_ldap import u

# Parse the ACL line to verify it is well formed
acl = u.Ldif.as_acl({"raw_acl": 'to * by dn="cn=admin,dc=example,dc=com" write'})
print(f"ACL: {acl.raw_acl}")
print(f"Server type: {acl.server_type}")
```

**Paged Search Timing Out**:

```python
from flext_ldap import m

# Reduce the page bound for slow servers
search_options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(objectClass=person)",
    size_limit=50,
)
print(f"Page size: {search_options.size_limit}")
```

**Entry Addition Fails**:

```python
from flext_ldap import m, u

entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(
        attributes={"cn": ["test"], "objectClass": ["person"]}
    ),
)

# Check entry normalization before adding it to the server
norm_result = u.Ldif.normalize_entry_dn(entry)
if norm_result.failure:
    print(f"Normalization failed: {norm_result.error}")
else:
    print(f"Normalized DN: {norm_result.unwrap().dn.value}")
```

##

## 📚 Additional Resources

- **Architecture Guide** - Universal LDAP architecture
- **API Reference** - Complete API documentation
- **Integration Guide** - ldif integration patterns
- **ACL Management** - Server-specific ACL handling
- **Troubleshooting** - Common issues and solutions

##

**Last Updated**: 2025-01-08 **Version**: 0.9.9 **Status**: Production-ready with
complete server implementations
