# Troubleshooting Guide

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [Connection Issues](#connection-issues)
  - [Connection Refused Errors](#connection-refused-errors)
  - [SSL/TLS Connection Errors](#ssltls-connection-errors)
- [Authentication Issues](#authentication-issues)
  - [Invalid Credentials](#invalid-credentials)
  - [DN Format Issues](#dn-format-issues)
- [Search and Query Issues](#search-and-query-issues)
  - [Search Filter Syntax Errors](#search-filter-syntax-errors)
  - [Search Base DN Not Found](#search-base-dn-not-found)
- [Performance Issues](#performance-issues)
  - [Slow Search Operations](#slow-search-operations)
  - [Connection Pool Exhaustion](#connection-pool-exhaustion)
- [Configuration Issues](#configuration-issues)
  - [Environment Variable Problems](#environment-variable-problems)
  - [Docker Environment Issues](#docker-environment-issues)
- [Development and Testing Issues](#development-and-testing-issues)
  - [Import Errors](#import-errors)
  - [Test Environment Setup](#test-environment-setup)
- [Error Message Reference](#error-message-reference)
  - [Common Error Patterns](#common-error-patterns)
  - [r Error Handling](#r-error-handling)
- [Debugging Tools and Techniques](#debugging-tools-and-techniques)
  - [Enable Debug Logging](#enable-debug-logging)
  - [Network Debugging](#network-debugging)
  - [Performance Profiling](#performance-profiling)
- [Getting Help](#getting-help)
  - [Information to Include in Bug Reports](#information-to-include-in-bug-reports)
  - [Diagnostic Information Collection](#diagnostic-information-collection)
  - [LDAP detector result contract](#ldap-detector-result-contract)

<!-- TOC END -->

## Table of Contents

- Troubleshooting Guide
  - Table of Contents
  - Connection Issues
    - Connection Refused Errors
    - SSL/TLS Connection Errors
  - Authentication Issues
    - Invalid Credentials
    - DN Format Issues
  - Search and Query Issues
    - Search Filter Syntax Errors
    - Search Base DN Not Found
  - Performance Issues
    - Slow Search Operations
    - Connection Pool Exhaustion
  - Configuration Issues
    - Environment Variable Problems
    - Docker Environment Issues
  - Development and Testing Issues
    - Import Errors
    - Test Environment Setup
  - Error Message Reference
    - Common Error Patterns
    - r Error Handling
  - Debugging Tools and Techniques
    - Enable Debug Logging
    - Network Debugging
    - Performance Profiling
  - Getting Help
    - Information to Include in Bug Reports
    - Diagnostic Information Collection

**Common issues, diagnostics, and solutions for flext-ldap**

This guide helps diagnose and resolve common problems with FLEXT-LDAP integration and
LDAP operations.

**Version**: 0.9.9 | **Test Coverage**: 35% | **Phase 2**: ✅ Complete **Architecture**:
Clean Architecture + DDD + Railway-oriented programming

---

## Connection Issues

### Connection Refused Errors

**Symptom:**

```yaml
ConnectionError: Connection failed: [Errno 111] Connection refused
```

**Diagnosis:**

```bash
# Test LDAP server connectivity
telnet ldap.example.com 389 # Standard LDAP port
telnet ldap.example.com 636 # LDAPS port

# Check if server is listening
nmap -p 389,636 ldap.example.com

# Test with ldapsearch (if available)
ldapsearch -x -H ldap://ldap.example.com:389 -D \
    "cn=admin,dc=example,dc=com" -w password -b "dc=example,dc=com"
```

**Solutions:**

1. **Verify server is running and accessible**
1. **Check firewall settings** - ensure ports 389/636 are open
1. **Confirm network connectivity** between client and server
1. **Validate DNS resolution** of LDAP server hostname

### SSL/TLS Connection Errors

**Symptom:**

```yaml
ConnectionError: TLS handshake failed
```

**Diagnosis:**

```bash
# Test SSL connection
openssl s_client -connect ldap.example.com:636 -verify 5

# Check certificate validity
openssl x509 -in /path/to/cert.pem -text -noout

# Test LDAP with StartTLS
ldapsearch -x -H ldap://ldap.example.com:389 -ZZ -D \
    "cn=admin,dc=example,dc=com" -w password
```

**Solutions:**

1. **Verify SSL certificate is valid and not expired**
1. **Check certificate chain completeness**
1. **Ensure CA certificate is installed**
1. **Configure certificate verification settings**

```python
from flext_ldap import m

# Development only: skip certificate verification
development = m.Ldap.ConnectionConfig(use_ssl=True, tls_validate="none")

# Proper certificate configuration
production = m.Ldap.ConnectionConfig(
    use_ssl=True,
    tls_validate="required",
    ca_certs_file="/etc/ssl/certs/ca-certificates.crt",
)
print(f"Development TLS: {development.tls_validate}")
print(f"Production TLS: {production.tls_validate}")
```

---

## Authentication Issues

### Invalid Credentials

**Symptom:**

```yaml
AuthenticationError: Authentication failed: Invalid credentials
```

**Diagnosis:**

```python
from flext_ldap import FlextLdapSettings, ldap, m

settings = FlextLdapSettings()
connection = m.Ldap.ConnectionConfig(
    host=settings.Ldap.host,
    port=settings.Ldap.port,
    bind_dn=settings.Ldap.bind_dn,
    bind_password=settings.Ldap.bind_password,
)

# Test the bind with the configured credentials
result = ldap.bind_account(connection)
if result.success:
    answer = result.unwrap()
    print(f"Bind accepted: {answer.accepted} ({answer.description})")
else:
    print(f"Bind failed: {result.error}")
```

**Solutions:**

1. **Verify bind DN format** - must be RFC 4514 compliant
1. **Check bind password** - ensure no special characters are escaped incorrectly
1. **Confirm user exists** in the directory
1. **Test with LDAP admin tools** first

### DN Format Issues

**Symptom:**

```yaml
SearchError: Invalid DN format
```

**Common DN Format Mistakes:**

```python
# ❌ WRONG - Spaces around commas
dn = "cn=John Doe , ou=users , dc=example , dc=com"

# ❌ WRONG - Wrong attribute names
dn = "name=John Doe,unit=users,domain=example"

# ✅ CORRECT - Proper RFC 4514 format
dn = "cn=John Doe,ou=users,dc=example,dc=com"

# ✅ CORRECT - Escaped special characters
dn = "cn=John\\, Doe,ou=users,dc=example,dc=com"
```

**Validation:**

```python
from flext_ldap import m


def validate_dn(dn_string: str) -> bool:
    """Validate DN format."""
    try:
        m.Ldif.DN(value=dn_string)
    except ValueError as error:
        print(f"Invalid DN: {error}")
        return False
    else:
        return True


# Test DN validation
test_dns = [
    "cn=John Doe,ou=users,dc=example,dc=com",
    "uid=john.doe,ou=people,dc=company,dc=org",
    "invalid-dn-format",
]

for test_dn in test_dns:
    result = validate_dn(test_dn)
    print(f"{test_dn}: {'✅' if result else '❌'}")
```

---

## Search and Query Issues

### Search Filter Syntax Errors

**Symptom:**

```yaml
SearchError: Bad search filter
```

**Common Filter Mistakes:**

```text
# ❌ WRONG - Missing parentheses
filter_str = "objectClass=person"

# ❌ WRONG - Invalid operators
filter_str = "(uid == john.doe)"

# ❌ WRONG - Unescaped special characters
filter_str = "(cn=John (Doe))"

# ✅ CORRECT - Proper LDAP filter syntax
filter_str = "(objectClass=person)"
filter_str = "(uid=john.doe)"
filter_str = "(cn=John \\28Doe\\29)"  # Escaped parentheses

# ✅ CORRECT - Complex filters
filter_str = "(&(objectClass=person)(uid=j*))"
filter_str = "(|(cn=John*)(mail=*@example.com))"
```

**Filter Validation:**

```python
from flext_ldap import ldap, m

# RFC 4515: escape the special characters of a filter value
user_input = "John (Doe)"
escaped = user_input.replace("\\", "\\\\")
escaped = escaped.replace("(", "\\28").replace(")", "\\29")

# The search parameter object carries the filter to the server
options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str=f"(cn={escaped})",
    scope="subtree",
)
result = ldap.search(options)
print(f"Search ok: {result.success}")
```

### Search Base DN Not Found

**Symptom:**

```yaml
SearchError: No such t.JsonValue: ou=users,dc=example,dc=com
```

**Diagnosis:**

```python
from flext_ldap import ldap, m

search_options = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(objectClass=*)",
    scope="onelevel",
    attributes=["dn", "objectClass"],
)

result = ldap.search(search_options)
if result.success:
    print("Available entries:")
    for entry in result.unwrap().entries:
        print(f"  {entry.dn}")
else:
    print(f"Root search failed: {result.error}")
```

---

## Performance Issues

### Slow Search Operations

**Symptoms:**

- Long response times for directory searches
- Timeout errors on large result sets

**Diagnosis:**

```python
import time

from flext_ldap import ldap, m


def diagnose_performance() -> None:
    """Compare search scopes and filters."""
    test_cases = [
        {
            "name": "Base scope (fastest)",
            "base_dn": "cn=admin,dc=example,dc=com",
            "scope": "base",
            "filter": "(objectClass=*)",
        },
        {
            "name": "One level scope",
            "base_dn": "dc=example,dc=com",
            "scope": "onelevel",
            "filter": "(objectClass=organizationalUnit)",
        },
        {
            "name": "Subtree scope (slowest)",
            "base_dn": "dc=example,dc=com",
            "scope": "subtree",
            "filter": "(objectClass=person)",
        },
    ]

    for test_case in test_cases:
        start_time = time.perf_counter()
        result = ldap.search(
            m.Ldap.SearchOptions(
                base_dn=test_case["base_dn"],
                filter_str=test_case["filter"],
                scope=test_case["scope"],
                attributes=["dn"],
                size_limit=100,
            )
        )
        duration = time.perf_counter() - start_time
        if result.success:
            count = len(result.unwrap().entries)
            print(f"{test_case['name']}: {count} results in {duration:.2f}s")
        else:
            print(f"{test_case['name']}: Failed - {result.error}")


diagnose_performance()
```

**Optimization Solutions:**

1. **Use specific base DNs:**

```python
from flext_ldap import m

# ❌ Inefficient - searches the entire directory
inefficient = m.Ldap.SearchOptions(
    base_dn="dc=example,dc=com",
    filter_str="(uid=john.doe)",
    scope="subtree",
)

# ✅ Efficient - searches a specific branch
efficient = m.Ldap.SearchOptions(
    base_dn="ou=users,dc=example,dc=com",
    filter_str="(uid=john.doe)",
    scope="onelevel",
)
```

1. **Optimize search filters:**

```python
# ❌ Inefficient - broad filter
filter_str = "(cn=*john*)"

# ✅ Efficient - indexed attribute with specific value
filter_str = "(uid=john.doe)"

# ✅ Efficient - compound filter with indexed attributes
filter_str = "(&(objectClass=person)(uid=john.doe))"
```

1. **Limit result sets:**

```python
from flext_ldap import m

search_options = m.Ldap.SearchOptions(
    base_dn="ou=users,dc=example,dc=com",
    filter_str="(objectClass=person)",
    scope="subtree",
    attributes=["uid", "cn"],  # Only needed attributes
    size_limit=100,  # Reasonable limit
    time_limit=10,  # Prevent long-running queries
)
```

### Connection Pool Exhaustion

**Symptoms:**

```yaml
ConnectionError: Connection pool exhausted
```

**Diagnosis:**

```python
from flext_ldap import FlextLdapSettings

settings = FlextLdapSettings()
print(f"Host: {settings.Ldap.host}")
print(f"Connection timeout: {settings.Ldap.timeout}")
```

**Solutions:**

1. **Increase pool size:**

```python
from flext_ldap import m

connection = m.Ldap.ConnectionConfig(
    host="ldap.example.com",
    port=389,
    timeout=10,  # Seconds before the connection attempt fails
    auto_bind=True,
)
print(f"Connecting to {connection.host}:{connection.port}")
```

1. **Implement connection reuse:**

```python
from collections.abc import Sequence

from flext_ldap import FlextLdap, ldap, m, p


class LdapService:
    """Reuse one facade instance for multiple operations."""

    def __init__(self) -> None:
        self._api: FlextLdap = ldap

    def connect_all(
        self, configurations: Sequence[m.Ldap.ConnectionConfig]
    ) -> list[p.Result[bool]]:
        """Connect every configuration through the same facade."""
        return [self._api.connect(config) for config in configurations]
```

---

## Configuration Issues

### Environment Variable Problems

**Diagnosis:**

```python
import os

from flext_ldap import FlextLdapSettings


def diagnose_config() -> None:
    """Check configuration values."""
    settings = FlextLdapSettings()

    print("LDAP Configuration:")
    print(f"  Host: {settings.Ldap.host}")
    print(f"  Port: {settings.Ldap.port}")
    print(f"  Use SSL: {settings.Ldap.use_ssl}")
    print(f"  Bind DN: {settings.Ldap.bind_dn}")

    # Check environment variables
    env_vars = [
        "FLEXT_LDAP_HOST",
        "FLEXT_LDAP_PORT",
        "FLEXT_LDAP_BIND_DN",
        "FLEXT_LDAP_BIND_PASSWORD",
        "FLEXT_LDAP_BASE_DN",
    ]

    print("\nEnvironment Variables:")
    for var in env_vars:
        value = os.getenv(var)
        if var == "FLEXT_LDAP_BIND_PASSWORD":
            value = "***" if value else None
        print(f"  {var}: {value}")


diagnose_config()
```

### Docker Environment Issues

**Common Docker Problems:**

1. **Service name resolution:**

```yaml
# docker-compose.yml
services:
  app:
    environment:
      - FLEXT_LDAP_HOST=ldap-server # Use service name, not localhost

  ldap-server:
    image: osixia/openldap:1.5.0
```

1. **Network connectivity:**

```bash
# Test from within container
docker exec -it app-container ping ldap-server
docker exec -it app-container telnet ldap-server 389
```

1. **Volume persistence:**

```yaml
services:
  ldap-server:
    volumes:
      - ldap_data:/var/lib/ldap
      - ldap_config:/etc/ldap/slapd.d
    # Ensure data persists between restarts
```

---

## Development and Testing Issues

### Import Errors

**Symptom:**

```text
ImportError: cannot import name 'FlextLdapClients' from 'flext_ldap'
```

**Diagnosis:**

```python
from importlib import metadata

from flext_ldap import FlextLdapModels, ldap

try:
    version = metadata.version("flext-ldap")
except metadata.PackageNotFoundError:
    print("flext-ldap not installed")
else:
    print(f"flext-ldap version: {version}")

print(f"✅ Facade available: {type(ldap).__name__}")
print(f"✅ Models namespace available: {FlextLdapModels.__name__}")
```

### Test Environment Setup

**Docker LDAP Server Issues:**

```bash
# Check if test server is running
docker ps | grep flext-ldap-test-server

# Check logs
docker logs flext-ldap-test-server

# Test connectivity
docker exec -it flext-ldap-test-server ldapsearch \
  -x -H ldap://localhost:389 \
  -D "cn=admin,dc=flext,dc=local" \
  -w "admin123" \
  -b "dc=flext,dc=local"

# Restart test server
docker stop flext-ldap-test-server
docker rm flext-ldap-test-server
make ldap-test-server
```

---

## Error Message Reference

### Common Error Patterns

| Error Type     | Pattern                     | Common Cause                    |
| -------------- | --------------------------- | ------------------------------- |
| Connection     | `Connection refused`        | Server down or port blocked     |
| Authentication | `Invalid credentials`       | Wrong username/password         |
| Authorization  | `Insufficient access`       | User lacks required permissions |
| Search         | `Bad search filter`         | Invalid LDAP filter syntax      |
| Search         | `No such t.JsonValue`       | Base DN doesn't exist           |
| Search         | `Size limit exceeded`       | Result set too large            |
| Timeout        | `Operation timed out`       | Slow server or network issues   |
| SSL/TLS        | `Certificate verify failed` | Invalid or expired certificate  |

### r Error Handling

```python
from flext_ldap import ldap, m

result = ldap.bind_account(
    m.Ldap.ConnectionConfig(bind_dn="cn=admin,dc=example,dc=com")
)

if result.success:
    answer = result.unwrap()
    print(f"Bind accepted: {answer.accepted}")
else:
    error_msg = result.error or ""
    print(f"Error: {error_msg}")
    if "invalid credentials" in error_msg.lower():
        print("Suggestion: Check the bind DN and password")
    elif "connection refused" in error_msg.lower():
        print("Suggestion: Check the LDAP server status")
    elif "no such object" in error_msg.lower():
        print("Suggestion: Verify the base DN exists in the directory")
```

---

## Debugging Tools and Techniques

### Enable Debug Logging

```python
import logging

from flext_ldap import u

logging.basicConfig(level=logging.DEBUG)
logger = u.fetch_logger(__name__)
logger.debug("LDAP debug logging enabled")
```

### Network Debugging

```bash
# Monitor LDAP traffic with tcpdump
sudo tcpdump -i any -s 0 -w ldap.pcap port 389 or port 636

# Analyze with Wireshark
wireshark ldap.pcap

# Test with different LDAP tools
ldapsearch -v -x -H ldap://server:389 -D \
    "cn=admin,dc=example,dc=com" -w password
ldapwhoami -v -x -H ldap://server:389 -D \
    "cn=admin,dc=example,dc=com" -w password
```

### Performance Profiling

```python
import cProfile
import pstats

from flext_ldap import ldap, m


def profile_ldap_operations() -> None:
    """Profile LDAP operations for performance analysis."""
    search_options = m.Ldap.SearchOptions(
        base_dn="dc=example,dc=com",
        filter_str="(objectClass=person)",
        scope="subtree",
        attributes=["uid", "cn", "mail"],
        size_limit=100,
    )

    # Perform multiple operations
    for _ in range(10):
        result = ldap.search(search_options)
        if result.failure:
            print(f"Search failed: {result.error}")


def run_profiling() -> None:
    """Profile ten searches and print the top functions."""
    profiler = cProfile.Profile()
    profiler.enable()
    profile_ldap_operations()
    profiler.disable()
    stats = pstats.Stats(profiler)
    stats.sort_stats("cumulative")
    stats.print_stats(20)  # Top 20 functions


# Run profiling
run_profiling()
```

---

## Getting Help

### Information to Include in Bug Reports

When reporting issues, include:

1. **Environment details:**

    - Python version
    - flext-ldap version
    - Operating system
    - LDAP server type and version

1. **Configuration:**

    - Sanitized configuration (no passwords)
    - Environment variables
    - Network setup (Docker, Kubernetes, etc.)

1. **Error details:**

    - Complete error messages
    - Stack traces
    - Relevant log output

1. **Reproduction steps:**

    - Minimal code example
    - Steps to reproduce
    - Expected vs actual behavior

### Diagnostic Information Collection

```python
import sys
from importlib import metadata

from flext_ldap import FlextLdapSettings


def collect_diagnostic_info() -> None:
    """Collect diagnostic information for bug reports."""
    print("=== FLEXT-LDAP Diagnostic Information ===")
    print(f"Python version: {sys.version}")
    print(f"Platform: {sys.platform}")

    # Package versions
    for package in ["flext-ldap", "flext-core", "ldap3", "pydantic"]:
        try:
            version = metadata.version(package)
        except metadata.PackageNotFoundError:
            print(f"{package}: Not installed")
        else:
            print(f"{package}: {version}")

    # Configuration (sanitized)
    settings = FlextLdapSettings()
    print(f"LDAP Host: {settings.Ldap.host}")
    print(f"LDAP Port: {settings.Ldap.port}")
    print(f"Use SSL: {settings.Ldap.use_ssl}")
    print("Bind credentials: [CONFIGURED]")


collect_diagnostic_info()
```

---

For additional support and community resources:

- [GitHub Issues](https://github.com/flext-sh/flext-ldap/issues) - Bug reports and
  feature requests
- [FLEXT Documentation](https://docs.flext.dev) - Framework documentation
- Examples - Working code examples

---

**Previous:** Integration Guide ←

### LDAP detector result contract

`FlextLdapServerDetector` referenced an unavailable protocol union during class creation
and attempted to instantiate a protocol for successful results. It now returns the
structural `p.Ldap.OperationResult` contract and constructs the existing
`m.Ldap.OperationResult` model. The result port exposes read-only properties matching
the frozen model, and the LDAP service admits structural model results. Two unused
private compatibility shims were removed after a workspace reference search. With the
staged LDIF candidate, the original import succeeds, a missing connection is rejected,
and a real result model satisfies the runtime-checkable port. Ruff and Pyrefly pass on
the three changed modules. Live LDAP detection and the complete suite remain unverified.

The connection and operation health interfaces also referenced the nonexistent
`p.Ldap.Response` union. Their existing model results are now exposed through the
structural `p.Ldap.SearchResult` contract, without changing the returned model. DN ports
in the LDAP client use `p.Ldif.DN`; delete and modify pass the already-normalized DN
value accepted by the existing adapter. Search-result views are read-only and
batch-statistics declare their actual model capability. The connection import passes
against the staged LDIF candidate. Ruff passes on the affected source files; Pyrefly
still reports eight missing LDAP protocol references in operations, so this is not
complete acceptance.

`SearchResult.entries` also used a structural LDIF protocol directly as a Pydantic field
without a schema. It now delegates validation to the existing LDIF entry model through
`ValidateAs` while retaining the protocol as its annotation. A real entry retains
identity and survives JSON roundtrip; the focused regression ran once successfully with
the staged LDIF candidate and an external Testmon database. This does not establish the
complete LDAP suite or live directory behavior.
