# Integration Guide

<!-- TOC START -->

- [Table of Contents](#table-of-contents)
- [FLEXT Ecosystem Integration](#flext-ecosystem-integration)
  - [Core FLEXT Dependencies](#core-flext-dependencies)
  - [Configuration Management](#configuration-management)
- [FastAPI Integration](#fastapi-integration)
  - [API Endpoints with LDAP Authentication](#api-endpoints-with-ldap-authentication)
- [Django Integration](#django-integration)
  - [Django Authentication Backend](#django-authentication-backend)
  - [Django User Sync Management Command](#django-user-sync-management-command)
- [Flask Integration](#flask-integration)
  - [Flask Application with LDAP Authentication](#flask-application-with-ldap-authentication)
- [Docker Integration](#docker-integration)
  - [Docker Compose Setup](#docker-compose-setup)
  - [Dockerfile with FLEXT-LDAP](#dockerfile-with-flext-ldap)
- [Kubernetes Integration](#kubernetes-integration)
  - [Kubernetes Deployment](#kubernetes-deployment)
- [ldif Integration](#ldif-integration)
  - [Entry Format Conversion](#entry-format-conversion)
  - [LDIF File Processing](#ldif-file-processing)
  - [Export to LDIF](#export-to-ldif)
  - [Server Servers Detection](#server-servers-detection)
  - [Universal LDAP Processor](#universal-ldap-processor)
- [Monitoring and Observability](#monitoring-and-observability)
  - [Prometheus Metrics](#prometheus-metrics)
  - [Health Check Endpoints](#health-check-endpoints)

<!-- TOC END -->

## Table of Contents

- Integration Guide
  - FLEXT Ecosystem Integration
    - Core FLEXT Dependencies
- FLEXT-Core integration
  - Configuration Management
- Environment-based configuration following FLEXT patterns
- Usage in FLEXT applications
  - FastAPI Integration
    - API Endpoints with LDAP Authentication
  - Django Integration
    - Django Authentication Backend
- settings.py
  - Django User Sync Management Command
  - Flask Integration
    - Flask Application with LDAP Authentication
  - Docker Integration
    - Docker Compose Setup
- docker-compose.yml
  - Dockerfile with FLEXT-LDAP
- Install system dependencies
- Install Python dependencies
- Copy application
- Health check
  - Kubernetes Integration
    - Kubernetes Deployment
- k8s-deployment.yml
  - ldif Integration
    - Entry Format Conversion
- Convert ldap3 entries to ldif format
- Convert search results to ldif
  - LDIF File Processing
  - Export to LDIF
  - Server Servers Detection
  - Universal LDAP Processor
- Usage
  - Monitoring and Observability
    - Prometheus Metrics
- Metrics
- Start metrics server
  - Health Check Endpoints

**Integrating flext-ldap with FLEXT ecosystem and external systems**

This guide covers integration patterns, FLEXT ecosystem usage, and third-party system
integration.

**Version**: 0.9.9 | **Test Coverage**: 35% | **Phase 2**: ✅ Complete **Architecture**:
Clean Architecture + DDD + Railway-oriented programming

---

## FLEXT Ecosystem Integration

### Core FLEXT Dependencies

FLEXT-LDAP builds on established FLEXT foundation patterns:

```python
from __future__ import annotations

from flext_ldap import ldap, m, p, u


class UserService:
    """Service using FLEXT patterns with LDAP operations."""

    def __init__(self) -> None:
        """Initialize the service with a logger."""
        self.logger = u.fetch_logger(__name__)

    def authenticate_user(
        self, username: str, password: str
    ) -> p.Result[p.Ldap.BindAnswer]:
        """Authenticate a user against the LDAP directory."""
        connection_config = m.Ldap.ConnectionConfig(
            bind_dn=username,
            bind_password=password,
        )
        result = ldap.bind_account(connection_config)
        if result.failure:
            self.logger.error(
                "Authentication failed", extra={"error": result.error}
            )
        return result
```

### Configuration Management

```python
from flext_ldap import FlextLdapSettings

# Environment-based configuration following FLEXT patterns
settings = FlextLdapSettings()
ldap_config = settings.Ldap

print(ldap_config.host, ldap_config.port, ldap_config.use_ssl)
```

---

## FastAPI Integration

### API Endpoints with LDAP Authentication

```python
from __future__ import annotations

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from flext_ldap import c, ldap, m, t

app = FastAPI(title="FLEXT LDAP API")
security = HTTPBearer()


def authenticate_token(
    credentials: Annotated[HTTPAuthorizationCredentials, Depends(security)],
) -> str:
    """Return the bearer token presented by the client."""
    return credentials.credentials


@app.post("/auth/login")
def login(username: str, password: str) -> t.JsonMapping:
    """User login endpoint with LDAP authentication."""
    result = ldap.bind_account(
        m.Ldap.ConnectionConfig(bind_dn=username, bind_password=password)
    )
    if result.failure:
        raise HTTPException(status_code=401, detail=result.error)

    answer = result.unwrap()
    return {
        c.ContextKey.USER_ID: username,
        "bind_answer": str(answer),
    }


@app.get("/users/search")
def search_users(
    token: Annotated[str, Depends(authenticate_token)],
    filter_str: str = "(objectClass=person)",
    limit: int = 100,
) -> t.JsonMapping:
    """Search users endpoint with LDAP integration."""
    if not token:
        raise HTTPException(status_code=401, detail="Missing bearer token")

    options = m.Ldap.SearchOptions(
        base_dn="ou=users,dc=example,dc=com",
        filter_str=filter_str,
        attributes=["uid", "cn", "mail"],
        size_limit=limit,
    )
    result = ldap.search(options)
    if result.failure:
        raise HTTPException(status_code=500, detail=result.error)

    entries = result.unwrap().entries
    return {
        "users": [str(entry.dn) for entry in entries],
        c.Aggregation.COUNT: len(entries),
    }
```

---

## Django Integration

### Django Authentication Backend

```python
from __future__ import annotations

from django.contrib.auth.backends import BaseBackend
from django.contrib.auth.models import User
from django.http import HttpRequest

from flext_ldap import ldap, m


class FlextLdapBackend(BaseBackend):
    """Django authentication backend using FLEXT-LDAP."""

    def authenticate(
        self,
        request: HttpRequest | None,
        username: str | None = None,
        password: str | None = None,
        **kwargs: object,
    ) -> User | None:
        """Authenticate a user against the LDAP directory."""
        _ = request, kwargs
        if not username or not password:
            return None

        connection_config = m.Ldap.ConnectionConfig(
            bind_dn=username,
            bind_password=password,
        )
        if ldap.bind_account(connection_config).failure:
            return None

        user, _created = User.objects.get_or_create(
            username=username,
            defaults={"is_active": True},
        )
        return user

    def get_user(self, user_id: int) -> User | None:
        """Get a user by its primary key."""
        return User.objects.filter(pk=user_id).first()


# settings.py
AUTHENTICATION_BACKENDS = [
    "myapp.auth.FlextLdapBackend",
    "django.contrib.auth.backends.ModelBackend",
]
```

### Django User Sync Management Command

```python
from __future__ import annotations

from django.core.management.base import BaseCommand, CommandParser

from flext_ldap import ldap, m


class Command(BaseCommand):
    """Sync users from LDAP to the Django database."""

    help = "Synchronize users from LDAP directory"

    def add_arguments(self, parser: CommandParser) -> None:
        """Register the command options."""
        _ = parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Show what would be synced without making changes",
        )

    def handle(self, *args: object, **options: object) -> None:
        """Run the synchronization."""
        _ = args
        dry_run = bool(options["dry_run"])
        result = ldap.search(
            m.Ldap.SearchOptions(
                base_dn="ou=users,dc=example,dc=com",
                filter_str="(objectClass=person)",
                attributes=["uid", "cn", "mail"],
            )
        )
        if result.failure:
            self.stderr.write(f"LDAP search failed: {result.error}")
            return

        for entry in result.unwrap().entries:
            prefix = "Would sync" if dry_run else "Synced"
            self.stdout.write(f"{prefix} {entry.dn}")
```

---

## Flask Integration

### Flask Application with LDAP Authentication

```python
from __future__ import annotations

from collections.abc import Callable
from functools import wraps

from flask import Flask, Response, jsonify, request

from flext_ldap import ldap, m

app = Flask(__name__)

RouteResponse = Response | tuple[Response, int]


def require_auth(handler: Callable[..., RouteResponse]) -> Callable[..., RouteResponse]:
    """Reject requests without valid LDAP credentials."""

    @wraps(handler)
    def decorated_function(*args: object, **kwargs: object) -> RouteResponse:
        auth = request.authorization
        if auth is None:
            return jsonify({"error": "Authentication required"}), 401
        connection_config = m.Ldap.ConnectionConfig(
            bind_dn=auth.username,
            bind_password=auth.password,
        )
        if ldap.bind_account(connection_config).failure:
            return jsonify({"error": "Authentication failed"}), 401
        return handler(*args, **kwargs)

    return decorated_function


@app.route("/api/users/search")
@require_auth
def search_users() -> RouteResponse:
    """Search users endpoint."""
    options = m.Ldap.SearchOptions(
        base_dn="ou=users,dc=example,dc=com",
        filter_str=request.args.get("filter", "(objectClass=person)"),
        attributes=["uid", "cn", "mail"],
    )
    result = ldap.search(options)
    if result.failure:
        return jsonify({"error": result.error}), 500
    return jsonify({"users": [str(entry.dn) for entry in result.unwrap().entries]})


if __name__ == "__main__":
    app.run()
```

---

## Docker Integration

### Docker Compose Setup

```yaml
# docker-compose.yml
version: "3.8"

services:
  app:
    build: .
    environment:
      - FLEXT_LDAP_HOST=ldap-server
      - FLEXT_LDAP_PORT=389
      - FLEXT_LDAP_BIND_DN=cn=admin,dc=example,dc=com
      - FLEXT_LDAP_BIND_PASSWORD=admin
      - FLEXT_LDAP_BASE_DN=dc=example,dc=com
    depends_on:
      - ldap-server
    ports:
      - "8000:8000"

  ldap-server:
    image: osixia/openldap:1.5.0
    environment:
      - LDAP_ORGANISATION=Example Corp
      - LDAP_DOMAIN=example.com
      - LDAP_ADMIN_PASSWORD=admin
    ports:
      - "389:389"
      - "636:636"
    volumes:
      - ldap_data:/var/lib/ldap
      - ldap_config:/etc/ldap/slapd.d

  ldap-admin:
    image: osixia/phpldapadmin:latest
    environment:
      - PHPLDAPADMIN_LDAP_HOSTS=ldap-server
    ports:
      - "8080:80"
    depends_on:
      - ldap-server

volumes:
  ldap_data:
  ldap_config:
```

### Dockerfile with FLEXT-LDAP

```dockerfile
FROM python:3.13-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    libldap2-dev \
    libsasl2-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy the project-owned Make/config sources, then provision through Make
COPY . .
RUN make setup

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "from flext_ldap.api import ldap; import  run(ldap.test_connection())"

EXPOSE 8000

CMD ["python", "-m", "myapp"]
```

---

## Kubernetes Integration

### Kubernetes Deployment

```yaml
# k8s-deployment.yml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: flext-ldap-app
spec:
  replicas: 3
  selector:
    matchLabels:
      app: flext-ldap-app
  template:
    metadata:
      labels:
        app: flext-ldap-app
    spec:
      containers:
        - name: app
          image: flext-ldap-app:latest
          ports:
            - containerPort: 8000
          env:
            - name: FLEXT_LDAP_HOST
              valueFrom:
                secretKeyRef:
                  name: ldap-settings
                  key: host
            - name: FLEXT_LDAP_BIND_DN
              valueFrom:
                secretKeyRef:
                  name: ldap-settings
                  key: bind_dn
            - name: FLEXT_LDAP_BIND_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: ldap-settings
                  key: bind_password
            - name: FLEXT_LDAP_BASE_DN
              valueFrom:
                configMapKeyRef:
                  name: ldap-settings
                  key: base_dn
          livenessProbe:
            httpGet:
              path: /health
              port: 8000
            initialDelaySeconds: 30
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /ready
              port: 8000
            initialDelaySeconds: 5
            periodSeconds: 5
          resources:
            requests:
              memory: "256Mi"
              cpu: "250m"
            limits:
              memory: "512Mi"
              cpu: "500m"

---
apiVersion: v1
kind: Secret
metadata:
  name: ldap-settings
type: Opaque
stringData:
  host: "ldap.example.com"
  bind_dn: "cn=service,dc=example,dc=com"
  bind_password: "service-password"

---
apiVersion: v1
kind: ConfigMap
metadata:
  name: ldap-settings
data:
  base_dn: "dc=example,dc=com"
  port: "636"
  use_ssl: c.ParserBooleanToken.TRUE
```

---

## ldif Integration

### Entry Format Conversion

FLEXT-LDAP uses ldif for universal LDIF entry handling with automatic server servers
detection:

```python
from flext_ldap import u

# Convert one LDIF record into the unified entry model
lines = [
    "dn: uid=jdoe,ou=users,dc=example,dc=com",
    "objectClass: inetOrgPerson",
    "uid: jdoe",
    "cn: John Doe",
]
result = u.parse_ldif_record(lines)
if result.success:
    entry = result.unwrap()
    attributes = entry.attributes.attributes if entry.attributes else {}
    print(f"DN: {entry.dn}")
    print(f"Attributes: {attributes}")
```

### LDIF File Processing

Process LDIF files with ldif integration:

```python
from pathlib import Path

from flext_ldap import ldap, u


def process_ldif_file() -> None:
    """Process an LDIF file and import its entries to the LDAP server."""
    content = Path("users.ldif").read_text(encoding="utf-8")

    for record in u.split_ldif_records(content):
        result = u.parse_ldif_record(record)
        if result.failure:
            print(f"Failed to parse record: {result.error}")
            continue

        entry = result.unwrap()
        add_result = ldap.add(entry)
        if add_result.success:
            print(f"Added: {entry.dn}")
        else:
            print(f"Failed to add {entry.dn}: {add_result.error}")


process_ldif_file()
```

### Export to LDIF

Export LDAP entries to LDIF format:

```python
from pathlib import Path

from flext_ldap import ldap, m


def export_to_ldif() -> None:
    """Export LDAP entries to an LDIF file."""
    options = m.Ldap.SearchOptions(
        base_dn="ou=users,dc=example,dc=com",
        filter_str="(objectClass=person)",
    )
    search_result = ldap.search(options)

    if search_result.failure:
        print(f"Search failed: {search_result.error}")
        return

    entries = search_result.unwrap().entries
    print(f"Found {len(entries)} entries")

    lines: list[str] = []
    for entry in entries:
        lines.extend((f"dn: {entry.dn}", ""))
    Path("export.ldif").write_text("\n".join(lines), encoding="utf-8")
    print("Export completed successfully")


export_to_ldif()
```

### Server Servers Detection

Use ldif servers system for automatic server detection:

```python
from __future__ import annotations

from flext_ldap import u


def detect_and_configure() -> str:
    """Detect the server type from its metadata."""
    server_type = u.resolve_server_type_value("OpenLDAP")
    metadata = u.server_metadata_for(server_type)

    print(f"Detected server: {metadata.server_type}")
    print(f"Extensions: {metadata.extensions}")
    return server_type


detect_and_configure()
```

### Universal LDAP Processor

Complete example combining ldif with server operations:

```python
from __future__ import annotations

from flext_ldap import p, u


class UniversalLdapProcessor:
    """Universal LDAP processor with LDIF integration."""

    def __init__(self) -> None:
        """Initialize the processor."""
        self.entries: list[p.Ldif.Entry] = []

    def load_ldif(self, content: str) -> int:
        """Parse every LDIF record and keep the valid entries."""
        for record in u.split_ldif_records(content):
            result = u.parse_ldif_record(record)
            if result.success:
                self.entries.append(result.unwrap())
        return len(self.entries)


processor = UniversalLdapProcessor()
count = processor.load_ldif("dn: dc=example,dc=com\nobjectClass: domain\n")
print(f"Imported {count} entries")
```

---

## Monitoring and Observability

### Prometheus Metrics

```python
from __future__ import annotations

import time

from prometheus_client import Counter, Histogram, start_http_server

from flext_ldap import ldap, m, p

ldap_operations_total = Counter(
    "ldap_operations_total",
    "Total LDAP operations",
    ["operation", "status"],
)

ldap_operation_duration = Histogram(
    "ldap_operation_duration_seconds",
    "LDAP operation duration",
    ["operation"],
)


class MetricsWrapper:
    """Wrapper to add metrics to LDAP operations."""

    def search_with_metrics(self, base_dn: str) -> p.Result[p.Ldap.SearchResult]:
        """Search LDAP while recording operation metrics."""
        start_time = time.time()

        try:
            result = ldap.search(m.Ldap.SearchOptions(base_dn=base_dn))
            status = "success" if result.success else "failure"
            ldap_operations_total.labels(operation="search", status=status).inc()
            return result
        finally:
            duration = time.time() - start_time
            ldap_operation_duration.labels(operation="search").observe(duration)


# Start metrics server
start_http_server(8001)
```

### Health Check Endpoints

```python
from __future__ import annotations

from fastapi import FastAPI

from flext_ldap import ldap

app = FastAPI()


@app.get("/health")
def health_check() -> dict[str, str]:
    """Basic health check endpoint."""
    return {"status": "healthy", "service": "flext-ldap-app"}


@app.get("/ready")
def readiness_check() -> dict[str, str]:
    """Readiness check with LDAP connectivity."""
    if ldap.is_connected:
        return {"status": "ready", "ldap": "connected"}
    return {"status": "not ready", "ldap": "disconnected"}
```

---

For more integration examples and patterns, see the examples/ directory.

---

**Next:** Troubleshooting Guide →
