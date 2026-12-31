# Getting Started with FLEXT-LDAP

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [Prerequisites](#prerequisites)
  - [System Requirements](#system-requirements)
  - [LDAP Server Requirements](#ldap-server-requirements)
- [Installation](#installation)
  - [Production Installation](#production-installation)
  - [Development Installation](#development-installation)
  - [Verify Installation](#verify-installation)
- [Configuration](#configuration)
  - [Environment Variables](#environment-variables)
  - [Configuration File](#configuration-file)
- [First Steps](#first-steps)
  - [Basic Connection Test](#basic-connection-test)
  - [Simple Directory Search](#simple-directory-search)
  - [User Authentication](#user-authentication)
- [Universal LDAP Interface](#universal-ldap-interface)
  - [Server-Specific Operations](#server-specific-operations)
  - [Entry Conversion (ldap3 ↔ ldif)](#entry-conversion-ldap3-ldif)
  - [Schema Discovery](#schema-discovery)
  - [ACL Management](#acl-management)
  - [Paged Search](#paged-search)
- [Development Environment](#development-environment)
  - [Test LDAP Server Setup](#test-ldap-server-setup)
  - [Run Tests](#run-tests)
  - [Development Workflow](#development-workflow)
- [Next Steps](#next-steps)
- [Troubleshooting](#troubleshooting)
  - [Common Issues](#common-issues)
- [Related Documentation](#related-documentation)

<!-- TOC END -->

## Table of Contents

- Getting Started with FLEXT-LDAP
  - Prerequisites
    - **System Requirements**
    - **LDAP Server Requirements**
  - Installation
    - **Production Installation**
- or with make upg
  - **Development Installation**
  - **Verify Installation**
  - Configuration
    - **Environment Variables**
- Basic LDAP server configuration
- Authentication
- Connection settings
  - **Configuration File**
  - First Steps
    - **Basic Connection Test**
    - **Simple Directory Search**
    - **User Authentication**
  - Universal LDAP Interface
    - **Server-Specific Operations**
    - **Entry Conversion (ldap3 ↔ ldif)**
- ldap3 → ldif
- ldif → ldap3
  - **Schema Discovery**
  - **ACL Management**
  - **Paged Search**
  - Development Environment
    - **Test LDAP Server Setup**
- Start OpenLDAP test server
- Verify server is running
- Stop test server
  - **Run Tests**
- Run all tests
- Run specific test categories
- Run with coverage
  - **Development Workflow**
- Daily development cycle
  - Next Steps
  - Troubleshooting
    - **Common Issues**

**LDAP directory services integration for the FLEXT ecosystem**

This guide covers installation, basic configuration, and first steps with flext-ldap.

**Version**: 0.9.9 | **Test Coverage**: 35% | **Phase 2**: ✅ Complete **Architecture**:
Clean Architecture + DDD + Railway-oriented programming

---

## Prerequisites

### **System Requirements**

- **Python 3.13+** with type system support
- **Poetry 1.8+** for dependency management
- **Git** for version control
- **Docker** (optional, for testing with OpenLDAP container)

### **LDAP Server Requirements**

**Production:**

- OpenLDAP 2.5+, Active Directory, or other LDAP v3 compliant server
- SSL/TLS configured (recommended)
- Service account with appropriate permissions

**Development/Testing:**

- Docker for running test LDAP server
- osixia/openldap:1.5.0 container (automatic setup available)

---

## Installation

### **Production Installation**

Install from PyPI:

```bash
ai-hub run -- pip install flext-ldap
# or provision the workspace checkout
make setup
```

### **Development Installation**

Clone and setup development environment:

```bash
git clone <repository-url>
cd flext-ldap
make setup      # Install dependencies, pre-commit hooks, dev tools
ai-hub run -- make check   # Run quality checks to verify installation
```

### **Verify Installation**

Test your installation:

```bash
ai-hub run -- python -c "from flext_ldap import ldap; print('Installation successful')"
```

---

## Configuration

### **Environment Variables**

Configure LDAP connection settings:

```bash
# Basic LDAP server configuration
export FLEXT_LDAP_HOST=ldap.example.com
export FLEXT_LDAP_PORT=636
export FLEXT_LDAP_USE_SSL=true
export FLEXT_LDAP_BASE_DN="dc=example,dc=com"

# Authentication
export FLEXT_LDAP_BIND_DN="cn=admin,dc=example,dc=com"
export FLEXT_LDAP_BIND_PASSWORD="your-password"

# Connection settings
export FLEXT_LDAP_TIMEOUT=30
export FLEXT_LDAP_POOL_SIZE=5
```

### **Configuration File**

Create `flext_ldap.settings.py`:

```python
from flext_ldap import FlextLdapSettings

settings = FlextLdapSettings(
    Ldap=FlextLdapSettings.LdapSettings(
        host="ldap.example.com",
        port=636,
        use_ssl=True,
        bind_dn="cn=admin,dc=example,dc=com",
        timeout=30,
    ),
)
print(f"Connecting to {settings.Ldap.host}:{settings.Ldap.port}")
```

---

## First Steps

### **Basic Connection Test**

```python
from flext_ldap import FlextLdapSettings, ldap, m

settings = FlextLdapSettings()
connection = m.Ldap.ConnectionConfig(
    host=settings.Ldap.host,
    port=settings.Ldap.port,
    use_ssl=settings.Ldap.use_ssl,
    bind_dn=settings.Ldap.bind_dn,
    bind_password=settings.Ldap.bind_password,
)

result = ldap.connect(connection)
if result.success:
    print("✅ LDAP connection successful")
else:
    print(f"❌ Connection failed: {result.error}")
```

### **Simple Directory Search**

```python
from flext_ldap import ldap, m

search_options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(objectClass=organizationalUnit)",
    scope="subtree",
    attributes=["ou", "description"],
)

result = ldap.search(search_options)
if result.success:
    entries = result.unwrap().entries
    print(f"Found {len(entries)} organizational units:")
    for entry in entries:
        print(f"  - {entry.dn}")
else:
    print(f"Search failed: {result.error}")
```

### **User Authentication**

```python
import os

from flext_ldap import m, u

connection = m.Ldap.ConnectionConfig(host="ldap.example.com")
result = u.Ldap.bind_account(
    connection,
    user="john.doe",
    password=os.environ["FLEXT_LDAP_BIND_PASSWORD"],
)
if result.success:
    answer = result.unwrap()
    print(f"✅ Bind accepted for {answer.dn}")
else:
    print(f"❌ Authentication failed: {result.error}")
```

---

## Universal LDAP Interface

### **Server-Specific Operations**

FLEXT-LDAP provides server-specific implementations with automatic server detection:

```python
from flext_ldap import ldap, m, u

server_type = u.Ldap.detect_server_type(
    vendor_name="OpenLDAP",
    vendor_version="2.6",
    naming_contexts=["dc=example,dc=com"],
    supported_extensions=[],
)
print(f"Detected server: {server_type}")

options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(objectClass=*)",
    attributes=["dn", "objectClass"],
)
result = ldap.search(options)
if result.success:
    print(f"Entries found: {len(result.unwrap().entries)}")
else:
    print(f"Search failed: {result.error}")
```

### **Entry Conversion (ldap3 ↔ ldif)**

Convert between ldap3 and ldif entry formats:

```python
from flext_ldap import ldap, m

# ldap → ldif: search results already carry LDIF entries
result = ldap.find_entry("cn=test,dc=example,dc=com")
if result.success:
    for entry in result.unwrap().entries:
        print(f"DN: {entry.dn}")

# ldif → ldap: build a typed entry and send it to the directory
entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=test,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(
        attributes={
            "objectClass": ["person"],
            "cn": ["test"],
            "sn": ["Test User"],
        }
    ),
)
add_result = ldap.add(entry)
print(add_result.success)
```

### **Schema Discovery**

Discover schema from different LDAP server types:

```python
from flext_ldap import ldap

result = ldap.find_entry(
    "cn=Subschema",
    attributes=["objectClasses", "attributeTypes", "ldapSyntaxes"],
)
if result.success:
    for schema_entry in result.unwrap().entries:
        print(f"Schema entry: {schema_entry.dn}")
else:
    print(f"Schema discovery failed: {result.error}")
```

### **ACL Management**

Manage server-specific ACLs:

```python
from flext_ldap import m, u

raw_acl = '{0}to * by dn="cn=admin,dc=example,dc=com" write'

# Parse one ACL line into the typed model
acl = u.Ldif.as_acl(m.Ldif.Acl(raw_acl=raw_acl))
print(f"Server type: {acl.server_type}")
print(f"Target: {acl.target}")

# Parse a whole ACL attribute value
parsed = u.Ldif.as_acls([m.Ldif.Acl(raw_acl=raw_acl)])
print(f"Parsed ACLs: {len(parsed)}")
```

### **Paged Search**

Execute paged searches with automatic pagination:

```python
from flext_ldap import ldap, m

# auto_range drives paged results over large result sets
connection = m.Ldap.ConnectionConfig(auto_range=True)
connected = ldap.connect(connection)
if connected.success:
    options = m.Ldap.SearchOptions(
        base_dn="ou=users,dc=example,dc=com",
        filter_str="(objectClass=person)",
        attributes=["uid", "cn", "mail"],
        size_limit=100,
    )
    result = ldap.search(options)
    if result.success:
        for entry in result.unwrap().entries:
            print(f"  DN: {entry.dn}")
    else:
        print(f"Search failed: {result.error}")
else:
    print(f"Connection failed: {connected.error}")
```

---

## Development Environment

### **Test LDAP Server Setup**

For development and testing, use Docker:

```bash
# Start OpenLDAP test server
make ldap-test-server

# Verify server is running
docker ps | grep flext-ldap-test-server

# Stop test server
make ldap-test-server-stop
```

### **Run Tests**

```bash
# Run all tests
ai-hub run -- make tests

# Run specific test categories
pytest tests/unit/           # Unit tests
pytest tests/integration/   # Integration tests (requires LDAP server)
pytest tests/e2e/          # End-to-end tests

# Run with coverage
pytest --cov=src/flext_ldap
```

### **Development Workflow**

```bash
# Daily development cycle
make format     # Auto-format code
ai-hub run -- make lints       # Check code style
ai-hub run -- make tests       # Run tests
ai-hub run -- make check   # Complete quality pipeline
```

---

## Next Steps

Once you have flext-ldap installed and working:

1. **Server Operations Guide** - Server-specific LDAP operations
1. **Architecture Guide** - Universal LDAP interface architecture
1. **API Reference** - Complete API documentation
1. **Integration Guide** - FLEXT ecosystem and ldif integration
1. **Examples** - Working code examples
1. **Development Guide** - Contributing to the project

---

## Troubleshooting

### **Common Issues**

**Connection refused:**

- Verify LDAP server is running and accessible
- Check firewall settings for LDAP port (389/636)
- Confirm SSL/TLS configuration

**Authentication failed:**

- Verify bind DN and password are correct
- Check user permissions in LDAP directory
- Ensure proper DN format (RFC 4514)

**Import errors:**

- Verify installation: `pip list | grep flext-ldap`
- Check Python version: `python --version` (requires 3.13+)
- Reinstall: `pip uninstall flext-ldap && pip install flext-ldap`

For more troubleshooting help, see Troubleshooting Guide.

## Related Documentation

**Within Project**:

- Architecture Overview - Clean Architecture and DDD implementation
- API Reference - Complete API documentation
- Configuration - Settings and environment management
- Development - Contributing and workflows
- Troubleshooting - Common issues and solutions
- Integration Guide - FLEXT ecosystem integration

**Across Projects**:

- [flext-core Foundation](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-core/docs/guides/railway-oriented-programming.md) -
  Railway-oriented programming patterns
- [flext-ldif Integration](https://github.com/flext-sh/flext/tree/0.12.0-dev/flext-ldif/docs/guides/integration.md) -
  LDIF processing integration

**External Resources**:

- [PEP 257 - Docstring Conventions](https://peps.python.org/pep-0257/)
- [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html)

---

**Next:** Architecture Overview →
