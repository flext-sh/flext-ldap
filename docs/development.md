# Development Guide

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [Development Environment Setup](#development-environment-setup)
  - [Prerequisites](#prerequisites)
  - [Initial Setup](#initial-setup)
  - [Development Tools Installation](#development-tools-installation)
- [Development Workflow](#development-workflow)
  - [Daily Development Commands](#daily-development-commands)
  - [Code Formatting](#code-formatting)
  - [Type Checking](#type-checking)
- [Testing Strategy](#testing-strategy)
  - [Test Categories](#test-categories)
  - [Docker LDAP Test Server](#docker-ldap-test-server)
  - [Coverage Analysis](#coverage-analysis)
- [Architecture Guidelines](#architecture-guidelines)
  - [Clean Architecture Layers](#clean-architecture-layers)
  - [Coding Standards](#coding-standards)
- [Code Quality Standards](#code-quality-standards)
  - [Type Safety Requirements](#type-safety-requirements)
  - [Import Organization](#import-organization)
- [Testing Guidelines](#testing-guidelines)
  - [Unit Test Structure](#unit-test-structure)
  - [Integration Test Structure](#integration-test-structure)
  - [Test Fixtures](#test-fixtures)
- [Documentation Standards](#documentation-standards)
  - [Code Documentation](#code-documentation)
  - [API Documentation](#api-documentation)
- [Performance Guidelines](#performance-guidelines)
  - [Connection Management](#connection-management)
  - [Search Optimization](#search-optimization)
  - [Best Practices](#best-practices)
- [Contribution Guidelines](#contribution-guidelines)
  - [Pull Request Process](#pull-request-process)
  - [Code Review Checklist](#code-review-checklist)

<!-- TOC END -->

## Table of Contents

- Development Guide
  - Development Environment Setup
    - Prerequisites
- Required system dependencies
  - Initial Setup
- Clone and setup development environment
- Install dependencies and development tools
- Verify installation
  - Development Tools Installation
- Install pre-commit hooks
- Install development dependencies
- Verify development setup
  - Development Workflow
    - Daily Development Commands
- Start development session
- Complete validation
  - Code Formatting
- Automatic formatting
- Manual formatting
- Import sorting
  - Type Checking
- Pyrefly validation
- Check gate
  - Testing Strategy
    - Test Categories
- Requires Docker LDAP server
  - Docker LDAP Test Server
- Start test LDAP server
- Verify server connectivity
- Stop test server
  - Coverage Analysis
- Generate coverage report
- Target high-impact modules first
  - Architecture Guidelines
    - Clean Architecture Layers
- src/flext_ldap/domain.py
- src/flext_ldap/entities.py
- src/flext_ldap/value_objects.py
- src/flext_core.py
- src/flext_ldap/api.py
- src/flext_ldap/services.py
- src/flext_ldap/clients.py
- src/flext_ldap/adapters.py
- src/flext_ldap/operations.py
- src/flext_ldap/repositories.py
  - Coding Standards
- ✅ CORRECT - Explicit error handling
- ❌ WRONG - Try/catch fallbacks
- ✅ CORRECT - Parameter objects for complex operations
- ❌ WRONG - Multiple parameters
  - Code Quality Standards
    - Type Safety Requirements
- All public APIs must have complete type annotations
- Generic types for r patterns
  - Import Organization
- Standard library imports
- Third-party imports
- FLEXT imports
- Local imports
  - Testing Guidelines
    - Unit Test Structure
    - Integration Test Structure
    - Test Fixtures
- tests/conftest.py
  - Documentation Standards
    - Code Documentation
    - API Documentation
  - Performance Guidelines
    - Connection Management
- Use connection pooling for high-traffic scenarios
  - Search Optimization
- Optimize LDAP searches
  - Best Practices
- Use context managers for resource management
- Batch operations for efficiency
  - Contribution Guidelines
    - Pull Request Process
    - Code Review Checklist

**Contributing to flext-ldap - Clean Architecture and FLEXT standards**

This guide covers development setup, coding standards, and contribution guidelines for
flext-ldap.

**Version**: 0.9.9 | **Test Coverage**: 35% | **Phase 2**: ✅ Complete **Architecture**:
Clean Architecture + DDD + Railway-oriented programming

---

## Development Environment Setup

### Prerequisites

```bash
# Required system dependencies
Python 3.13+
Poetry 1.8+
Git 2.40+
Docker 24.0+ (for LDAP testing)
Make 4.0+
```

### Initial Setup

```bash
# Clone and setup development environment
git clone <repository-url>
cd flext-ldap

# Install dependencies and development tools
make setup

# Verify installation
ai-hub run -- make check
```

### Development Tools Installation

```bash
# Install pre-commit hooks
pre-commit install

# Install development dependencies
make setup --with dev,test,docs

# Verify development setup
ai-hub run -- python -c "from flext_ldap import ldap; print('✅ Development setup complete')"
```

---

## Development Workflow

### Daily Development Commands

```bash
# Start development session
make setup      # Ensure environment is ready
make format     # Auto-format code (ruff + black)
ai-hub run -- make lints       # Check code style and issues
ai-hub run -- make tests       # Run test suite

# Complete validation
ai-hub run -- make check # Run static quality gates
```

### Code Formatting

```bash
# Automatic formatting
make format

# Manual formatting
ruff format src/ tests/
ruff check src/ tests/ --fix

# Import sorting
ruff check src/ tests/ --select I --fix
```

### Type Checking

```bash
# Pyrefly validation (type checker)
ai-hub run -- make lints

# Full static gates
ai-hub run -- make check
```

---

## Testing Strategy

### Test Categories

**Unit Tests** - Domain logic and value objects:

```bash
pytest tests/unit/ -v
pytest tests/unit/test_entities.py::TestFlextLdapUser -v
```

**Integration Tests** - Real LDAP operations:

```bash
# Requires Docker LDAP server
pytest tests/integration/ -v
pytest tests/integration/test_ldap_operations.py -v
```

**End-to-End Tests** - Complete workflows:

```bash
pytest tests/e2e/ -v
pytest tests/e2e/test_enterprise_workflows.py -v
```

### Docker LDAP Test Server

```bash
# Start test LDAP server
make ldap-test-server

# Verify server connectivity
docker exec -it flext-ldap-test-server ldapsearch \
  -x -H ldap://localhost:389 \
  -D "cn=admin,dc=flext,dc=local" \
  -w "admin123" \
  -b "dc=flext,dc=local"

# Stop test server
make ldap-test-server-stop
```

### Coverage Analysis

```bash
# Generate coverage report
pytest --cov=src/flext_ldap --cov-report=html
open htmlcov/index.html

# Target high-impact modules first
pytest --cov=src/flext_ldap --cov-report=term-missing | grep -E "operations\.py|services\.py|adapters\.py"
```

---

## Architecture Guidelines

### Clean Architecture Layers

**Domain Layer** (Business logic):

```python
# src/flext_ldap/domain.py
# src/flext_ldap/entities.py
# src/flext_ldap/value_objects.py
# src/flext_core.py
```

**Application Layer** (Use cases):

```python
# src/flext_ldap/api.py
# src/flext_ldap/services.py
```

**Infrastructure Layer** (External concerns):

```python
# src/flext_ldap/clients.py
# src/flext_ldap/adapters.py
# src/flext_ldap/operations.py
# src/flext_ldap/repositories.py
```

### Coding Standards

**1. Single Responsibility Classes**

```python
from flext_ldap import FlextLdap, ldap, p, u


class LdapUserService:
    """Single responsibility - user operations only."""

    def __init__(self) -> None:
        self._api: FlextLdap = ldap
        self.logger = u.fetch_logger(__name__)

    def find_user(self, dn: str) -> p.Result[p.Ldap.SearchResult]:
        """Find one user entry by distinguished name."""
        self.logger.debug("Searching user", dn=dn)
        return self._api.find_entry(dn)
```

**2. r Pattern**

```python
from flext_ldap import ldap, m, p, r


# ✅ CORRECT - Explicit error handling
def create_user(entry: m.Ldif.Entry) -> p.Result[p.Ldap.OperationResult]:
    result = ldap.add(entry)
    if result.failure:
        return r.fail(f"User creation failed: {result.error}")
    return r.ok(result.unwrap())


# ❌ WRONG - Fallback that hides the failure
def create_user_unsafe(entry: m.Ldif.Entry) -> p.Ldap.OperationResult | None:
    return ldap.add(entry).unwrap_or(None)  # FORBIDDEN
```

**3. Parameter Object Pattern**

```python
from flext_ldap import ldap, m, p


# ✅ CORRECT - The typed parameter object
def search_entries(request: m.Ldap.SearchOptions) -> p.Result[p.Ldap.SearchResult]:
    """Run one search with a parameter object."""
    return ldap.search(request)


options = m.Ldap.SearchOptions(
    base_dn="ou=users,dc=example,dc=com",
    filter_str="(objectClass=person)",
    scope="subtree",
    size_limit=100,
    time_limit=30,
)
search_entries(options)


# ❌ WRONG - Loose primitive payload
payload = {"base_dn": "dc=example,dc=com", "filter": "(objectClass=person)"}
```

**4. Value Object Validation**

```python
from flext_ldap import m


def parse_dn(value: str) -> m.Ldif.DN | None:
    """Parse a DN, returning None when it is invalid."""
    try:
        dn = m.Ldif.DN(value=value)
    except ValueError:
        return None
    return dn


dn = parse_dn("cn=John Doe,ou=users,dc=example,dc=com")
print(dn.value if dn is not None else "invalid DN")
```

---

## Code Quality Standards

### Type Safety Requirements

```python
from flext_ldap import p, r


def first_or_fail[T](items: list[T], message: str) -> p.Result[T]:
    """Keep the payload type across the railway."""
    if not items:
        return r.fail(message)
    return r.ok(items[0])
```

### Import Organization

```python
# Standard library imports

# Third-party imports
```

---

## Testing Guidelines

### Unit Test Structure

```python
import pytest

from flext_ldap import m


class TestLdifDn:
    """Test the DN value object behavior."""

    def test_valid_dn(self) -> None:
        """Test valid DN data passes validation."""
        dn = m.Ldif.DN(value="cn=john.doe,ou=users,dc=example,dc=com")
        assert dn.value.startswith("cn=john.doe")

    def test_invalid_dn(self) -> None:
        """Test invalid DN data fails validation."""
        with pytest.raises(ValueError, match="RFC 4514"):
            m.Ldif.DN(value="invalid-dn")

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("cn=john.doe,ou=users,dc=example,dc=com", True),
            ("invalid-dn", False),
        ],
    )
    def test_dn_validation(self, value: str, *, expected: bool) -> None:
        """Test DN validation with parameters."""
        try:
            m.Ldif.DN(value=value)
        except ValueError:
            assert not expected
        else:
            assert expected
```

### Integration Test Structure

```python
import pytest

from flext_ldap import ldap, m


@pytest.mark.integration
@pytest.mark.io
class TestLdapOperations:
    """Integration tests with real LDAP server."""

    def test_find_entry(self) -> None:
        """Test finding one entry by distinguished name."""
        result = ldap.find_entry("cn=admin,dc=flext,dc=local")
        assert result.success

    def test_user_search(self) -> None:
        """Test user search functionality."""
        search_options = m.Ldap.SearchOptions(
            base_dn="dc=flext,dc=local",
            filter_str="(objectClass=person)",
            scope="subtree",
            attributes=["uid", "cn", "mail"],
        )

        result = ldap.search(search_options)
        assert result.success
```

### Test Fixtures

```python
import pytest

from flext_ldap import m


# tests/conftest.py


@pytest.fixture(scope="session")
def ldap_connection() -> m.Ldap.ConnectionConfig:
    """Provide the connection configuration of the test server.

    Returns:
        The connection configuration for the LDAP test server.

    """
    return m.Ldap.ConnectionConfig(host="localhost", port=3390)


@pytest.fixture
def search_options() -> m.Ldap.SearchOptions:
    """Build one reusable search parameter object."""
    return m.Ldap.SearchOptions(
        base_dn="dc=flext,dc=local",
        filter_str="(objectClass=person)",
        scope="subtree",
    )
```

---

## Documentation Standards

### Code Documentation

```python
from flext_ldap import FlextLdap, m, p


class LdapDirectory:
    """High-level LDAP API following Clean Architecture patterns.

    This class serves as the main entry point for LDAP operations,
    providing a unified interface that abstracts infrastructure concerns.

    Examples:
        Basic usage:
        >>> api = FlextLdap.fetch_global()
        >>> result = api.search(m.Ldap.SearchOptions(base_dn="dc=example,dc=com"))
        >>> if result.success:
        ...     print("Search completed")

    """

    def find_entry(self, dn: str) -> p.Result[p.Ldap.SearchResult]:
        """Find one entry by distinguished name.

        Args:
            dn: Distinguished name of the entry.

        Returns:
            The search result on success, or an error message on failure.

        Raises:
            No exceptions raised - all errors returned via r.

        Examples:
            >>> result = FlextLdap.fetch_global().find_entry("cn=admin,dc=example")
            >>> if result.success:
            ...     print(f"Found: {result.unwrap()}")

        """
        return FlextLdap.fetch_global().find_entry(dn)
```

### API Documentation

All public APIs require comprehensive documentation including:

- Purpose and responsibility
- Parameter descriptions with types
- Return value descriptions
- r usage patterns
- Complete working examples
- Integration with Clean Architecture layers

---

## Performance Guidelines

### Connection Management

```python
from flext_ldap import m

# Connection settings for high-traffic scenarios
connection = m.Ldap.ConnectionConfig(
    host="ldap.example.com",
    port=389,
    timeout=5,  # Adjust based on load
    auto_bind=True,
)
print(f"Connecting to {connection.host}:{connection.port}")
```

### Search Optimization

```python
from flext_ldap import m

search_options = m.Ldap.SearchOptions(
    base_dn="ou=users,dc=example,dc=com",  # Use specific base DN
    filter_str="(&(objectClass=person)(uid=j*))",  # Indexed attributes
    scope="onelevel",  # Minimal scope needed
    attributes=["uid", "cn"],  # Only required attributes
    size_limit=50,  # Reasonable page size
    time_limit=10,  # Prevent long-running searches
)
```

### Best Practices

```python
from flext_ldap import ldap, m

# One connection reused for every operation
connection = m.Ldap.ConnectionConfig(host="ldap.example.com")
connected = ldap.connect(connection)
if connected.success:
    result = ldap.search(m.Ldap.SearchOptions(base_dn="dc=example,dc=com"))
    print(result)
    ldap.disconnect()

# Batch operations for efficiency
entry = m.Ldif.Entry(
    dn=m.Ldif.DN(value="cn=user1,dc=example,dc=com"),
    attributes=m.Ldif.Attributes(attributes={"cn": ["user1"]}),
)
batch = ldap.batch_upsert([entry])
print(batch.success)
```

---

## Contribution Guidelines

### Pull Request Process

1. **Create Feature Branch**

    ```bash
    ai-hub run -- git checkout -b feature/ldap-group-management
    ```

1. **Implement Changes**

    ```bash
    # Follow development workflow
    make format
    ai-hub run -- make lints
    ai-hub run -- make tests
    ```

1. **Validate Quality**

    ```bash
    ai-hub run -- make check # Must pass static gates; run make tests separately
    ```

1. **Submit Pull Request**

    - Clear description of changes
    - Reference related issues
    - Include test coverage
    - Update documentation if needed

### Code Review Checklist

- [ ] Follows Clean Architecture patterns
- [ ] Uses r for error handling
- [ ] Includes comprehensive tests
- [ ] Type annotations complete
- [ ] Documentation updated
- [ ] No infrastructure leakage into domain
- [ ] Parameter objects used for complex operations
- [ ] Integration tests pass with Docker LDAP server

---

For more development resources:

- Architecture Guide - Understanding Clean Architecture
- API Reference - Complete API documentation
- Examples - Working code examples

---

**Next:** Integration Guide →
