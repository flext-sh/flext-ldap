# Development Guide

<!-- TOC START -->

- [Overview](#overview)
- [Table of Contents](#table-of-contents)
  - [Getting Started](#getting-started)
  - [Development Practices](#development-practices)
  - [Contributing](#contributing)
- [Quick Start](#quick-start)
  - [Initial Setup](#initial-setup)
  - [Development Cycle](#development-cycle)
- [Quality Standards](#quality-standards)
  - [ZERO TOLERANCE](#zero-tolerance)
  - [Code Quality Rules](#code-quality-rules)
- [Testing](#testing)
  - [Test Categories](#test-categories)
  - [Docker Test Server](#docker-test-server)
- [Essential Commands](#essential-commands)
- [FLEXT Patterns](#flext-patterns)
  - [Railway-Oriented Programming](#railway-oriented-programming)
  - [Use x](#use-x)
  - [Pydantic v2 Models](#pydantic-v2-models)
- [Git Workflow](#git-workflow)
  - [Branch Naming](#branch-naming)
  - [Commit Messages](#commit-messages)
- [Pull Request Checklist](#pull-request-checklist)
- [Getting Help](#getting-help)
  - [Resources](#resources)
  - [Communication](#communication)
- [Best Practices](#best-practices)
  - [DO ✅](#do)
  - [DON'T ❌](#dont)
- [Related Documentation](#related-documentation)

<!-- TOC END -->

**Version**: 1.0 **Date**: 2025-01-24 **Target**: v0.12.0-dev+

## Overview

Comprehensive development guides for contributing to flext-ldap, including setup,
workflow, testing, and quality standards.

## Table of Contents

### Getting Started

1. **Setup** - Development environment setup
1. **Workflow** - Development workflow and git process
1. **Quality Gates** - ZERO TOLERANCE standards

### Development Practices

1. **Testing Guide** - Unit, integration, E2E testing
1. **Code Standards** - Style, types, documentation
1. **Architecture Guide** - Clean Architecture patterns

### Contributing

1. **Contributing** - How to contribute
1. **Pull Request Guide** - PR process and checklist
1. **Release Process** - Versioning and releases

## Quick Start

### Initial Setup

```bash
# Clone repository
git clone <repository-url>
cd flext-ldap

# Setup development environment
make setup

# Verify installation
make check
```

### Development Cycle

```bash
# 1. Create feature branch
git checkout -b feature/my-feature

# 2. Make changes
# ... edit files ...

# 3. Run quality gates (MANDATORY)
make check

# 4. Run tests
make tests

# 5. Commit and push
git add .
git commit -m "feat: add new feature"
git push origin feature/my-feature

# 6. Create pull request
```

## Quality Standards

### ZERO TOLERANCE

**Required before EVERY commit**:

```bash
make check # Static quality gates
make tests # Test suite
```

**Standards**:

- ✅ Ruff linting: ZERO violations
- ✅ Pyrefly type checking: ZERO errors
- ✅ Bandit security: ZERO critical issues
- ✅ Test coverage: 75%+ for new features
- ✅ All tests passing

### Code Quality Rules

1. **Use r[T]** for all operations
1. **Complete type annotations** (Python 3.13+ syntax)
1. **Pydantic v2** for models
1. **Clean Architecture** - respect layer boundaries
1. **Zero duplication** - use flext-core patterns

## Testing

### Test Categories

```bash
pytest -m unit        # Fast unit tests
pytest -m integration # Integration tests (Docker)
pytest -m ldap        # LDAP-specific tests
pytest -m "not slow"  # Fast tests only
```

### Docker Test Server

```bash
make ldap-start  # Start OpenLDAP test container
make ldap-health # Check health
make ldap-stop   # Stop container
```

## Essential Commands

```bash
# Quality gates
make check # Static quality gates
make tests  # Test suite

# Auto-fix
make format # Format code
make check    # Auto-fix linting issues

# Docker
make ldap-start # Start test LDAP server
make ldap-stop  # Stop test LDAP server

# Cleanup
make clean     # Clean build artifacts
make clean-all # Deep clean including venvs
```

## FLEXT Patterns

### Railway-Oriented Programming

```python
from __future__ import annotations

from collections.abc import (
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    MutableSequence,
    Sequence,
)

from flext_core import p, r


def my_operation(data: dict) -> p.Result[ProcessedData]:
    """Always return r[T]."""
    if not data:
        return r[ProcessedData].fail("Data required")

    return validate(data).flat_map(transform).map(enrich)
```

### Use x

```python
from __future__ import annotations

from collections.abc import (
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    MutableSequence,
    Sequence,
)

from flext_core import s


class MyService(s[None]):
    """Inherit from s to get mixins."""

    def operation(self):
        # Use inherited properties
        self.logger.info("message")  # From x
        timeout = self.settings.timeout  # From x
        service = self.container.resolve("service")  # From x
```

### Pydantic v2 Models

```python
from __future__ import annotations

from collections.abc import (
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    MutableSequence,
    Sequence,
)

from pydantic import PositiveInt


class Config(m.BaseModel):
    """Use Pydantic v2 native types."""

    timeout: PositiveInt  # Built-in validation
    host: str
```

## Git Workflow

### Branch Naming

- `feature/description` - New features
- `fix/description` - Bug fixes
- `refactor/description` - Refactoring
- `docs/description` - Documentation
- `test/description` - Test improvements

### Commit Messages

Follow Conventional Commits:

```text
feat: add new LDAP operation
fix: resolve connection timeout issue
refactor: simplify authentication logic
docs: update API documentation
test: add integration tests for OID
```

## Pull Request Checklist

- [ ] Code follows FLEXT patterns
- [ ] All quality gates pass (`make check`)
- [ ] Tests pass (`make tests`)
- [ ] Test coverage maintained (75%+)
- [ ] Documentation updated
- [ ] CHANGELOG updated (if applicable)
- [ ] No breaking changes (or documented)
- [ ] Self-review completed

## Getting Help

### Resources

- **Architecture**: docs/architecture/
- **API Reference**: docs/api/
- **Refactoring Docs**: docs/refactoring/

### Communication

- **Issues**: GitHub Issues
- **Discussions**: GitHub Discussions
- **Security**: Private maintainer contact

## Best Practices

### DO ✅

- Use r[T] for all operations
- Complete type annotations
- Follow Clean Architecture
- Write tests for new features
- Document public APIs
- Run `make check` before commits

### DON'T ❌

- Use exceptions for business logic
- Duplicate flext-core functionality
- Skip quality gates
- Commit without tests
- Break layer boundaries
- Use `Any` types

## Related Documentation

- Architecture - System architecture
- API Reference - Complete API docs
- Migration Guide - v0.9.0 → v0.12.0-dev

---

**Last Updated**: 2025-01-24 **Maintainer**: FLEXT Team
