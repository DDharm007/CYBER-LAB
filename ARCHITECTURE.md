# CYBER//LAB — Architecture

## 1. System Overview

CYBER//LAB is a modular, container-native cybersecurity intelligence and security analysis platform uniting 10 defensive security tools inside a single workstation interface.

```text
+-----------------------------------------------------------------------+
|                         Client Browser                                |
|          React + TypeScript (strict) + Vite + Tailwind CSS            |
+----------------------------------+------------------------------------+
                                   | HTTPS / HTTP (/api/v1/*)
                                   v
+-----------------------------------------------------------------------+
|                    Nginx Reverse Proxy (Container)                    |
|     Serves Vite static bundle  |  Proxies /api/* -> python-api:8000   |
+----------------------------------+------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|                   Python Backend API (FastAPI)                        |
|  Auth/RBAC | Audit | Tool APIs | Analytical Engines | Report Exports  |
|  SQLAlchemy 2 + Alembic | Pydantic v2 | Structured JSON Logging       |
+-----------------+----------------------------------+------------------+
                  |                                  |
                  | SQLAlchemy 2                     | HTTP (X-Internal-Token)
                  v                                  v
+---------------------------------+  +----------------------------------+
|        PostgreSQL 16            |  |   Rust Worker (network-engine)   |
|  15 relational tables           |  |   Tokio + Axum persistent svc    |
|  UUID PKs | TIMESTAMPTZ | JSONB |  |   shared-core policy & SHA-256   |
|  Persistent Docker volume       |  |   Bounded TCP scanning engine    |
+---------------------------------+  +----------------------------------+
```

## 2. Monorepo Structure

```text
CYBER-LAB/
├── frontend/                  # React + TypeScript (strict) + Vite + Tailwind CSS
├── backend/
│   ├── python/                # FastAPI + Pydantic v2 + SQLAlchemy 2 + Pytest
│   │   ├── app/
│   │   │   ├── api/v1/        # Versioned REST routers
│   │   │   ├── core/          # Config, logging, security, RBAC, rate limit, errors
│   │   │   ├── database/      # Engine, session, declarative base, seed
│   │   │   ├── models/        # 15 SQLAlchemy 2 ORM models
│   │   │   ├── repositories/  # Data access layer
│   │   │   ├── schemas/       # Pydantic v2 DTOs
│   │   │   ├── services/      # Auth, audit, tool orchestration services
│   │   │   ├── engines/       # Security analysis engines
│   │   │   ├── workers/       # Long-running task coordination
│   │   │   └── integrations/  # Rust engine client, NVD CVE client
│   │   ├── tests/
│   │   ├── main.py
│   │   ├── pyproject.toml
│   │   └── requirements.txt
│   └── rust/                  # Cargo workspace
│       ├── Cargo.toml
│       └── crates/
│           ├── shared-core/   # Target authorization policy, CIDR validation, SHA-256
│           └── network-engine/# Tokio + Axum high-concurrency worker HTTP service
├── migrations/                # Alembic migrations
├── documentation/             # Technical & deployment documentation
├── infrastructure/            # Dockerfiles & Nginx reverse proxy config
├── scripts/                   # Local PowerShell development & test helpers
├── .github/workflows/ci.yml   # Continuous integration workflow
├── docker-compose.yml         # Local & single-host container orchestration
├── Dockerfile                 # Production Python API container image
└── .env.example               # Documented environment variables
```

## 3. Service Boundaries

### Python (FastAPI)
- Owns the public REST API (`/api/v1/*`), JWT authentication, Argon2id password hashing, RBAC, session tracking, and audit logging.
- Owns PostgreSQL persistence via SQLAlchemy 2 and Alembic migrations.
- Implements analytical engines where Python's ecosystem excels: password entropy & pattern analysis, URL/email phishing indicators & SSRF-guarded inspection, streaming log parsing, Mini SIEM correlation, brute-force time-window detection, CVE vulnerability matching, configurable Python port scanner, incident response lifecycle, and JSON/CSV/PDF report exports.

### Rust (`shared-core` & `network-engine`)
- Runs as a persistent Tokio + Axum internal HTTP service (default `127.0.0.1:8090`), never exposed directly to the public internet.
- Authenticated via shared internal header (`X-Internal-Token`) when executing privileged operations.
- Used strictly where memory safety, low-overhead concurrency, or streaming I/O adds measurable value:
  - `shared-core`: target IP/CIDR authorization policy, cloud-metadata blocklist (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`), CIDR prefix size limits, and streaming 64 KB SHA-256 file hashing.
  - `network-engine`: bounded-concurrency, rate-limited TCP scanning and high-throughput directory integrity hashing.
- Python probes Rust availability on `/api/v1/health` and truthfully reports `online` or `unreachable` without fabricating scan outputs.

## 4. Data Architecture

PostgreSQL 16 is the primary database, with portable SQLAlchemy 2 column types (`Uuid(as_uuid=True)` and `JSON().with_variant(JSONB(), "postgresql")`) so automated tests and local developer machines without Docker/PostgreSQL can run cleanly on SQLite while PostgreSQL DDL compilation is verified in CI/tests.

Core 15 tables:
- Auth & Governance: `roles`, `users`, `user_sessions`, `audit_logs`
- Scanning: `scan_sessions`, `scan_targets`, `scan_results`
- SIEM & Detection: `security_events`, `detected_threats`
- Vulnerability & Integrity: `vulnerability_findings`, `integrity_records`
- Incident Response: `incidents`, `incident_evidence`
- Platform: `reports`, `tool_settings`

## 5. Deployment Strategy (Container-Native)

CYBER//LAB deploys from a single monorepo using standard OCI containers (Docker / Docker Compose or any container host such as a VM, Kubernetes, Fly.io, Railway, or Render):
- **Frontend container**: Multi-stage Node build producing static Vite assets served by Nginx with SPA fallback and `/api/` reverse proxy.
- **Python API container**: Multi-stage Python 3.12-slim image running Uvicorn as a non-root user.
- **Rust Worker container**: Multi-stage Rust builder -> Debian slim runtime running `network-engine` as a non-root user.
- **PostgreSQL 16**: Persistent volume locally (`cyberlab_pgdata`) or managed PostgreSQL in production.
- **No serverless time-limit compromises**: Persistent scanners, file integrity monitors, and background correlation jobs execute reliably inside dedicated long-lived worker containers.

## 6. Security & Data Flow Guarantees
1. **Zero fabricated data**: Dashboard KPIs, SIEM feeds, scans, and findings derive exclusively from real database records or live engine execution.
2. **Secret hygiene**: Passwords entered into Tool 02 (Password Analyzer) are analyzed in memory, never persisted, never logged, and never transmitted externally. Structured JSON logging redacts sensitive keys.
3. **Authorized targets only**: Network scanners enforce explicit user confirmation and allowlisted private/authorized CIDR ranges while blocking cloud metadata addresses.
4. **Standardized errors**: Every API error uses `{ "error": { "code", "message", "details", "request_id" } }`.
5. **Hardened HTTP headers**: Responses enforce `Content-Security-Policy`, `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on auth and password-analyzer endpoints, and `Content-Length` upload limits.

## 7. Related Documentation
- [API Reference](./documentation/API_REFERENCE.md)
- [Operator Tools Guide](./documentation/TOOLS_GUIDE.md)
- [Deployment Guide](./documentation/DEPLOYMENT.md)
- [Security Policy](./SECURITY.md)
