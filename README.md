# CYBER//LAB

> **EXPLORE. DETECT. INVESTIGATE. DEFEND.**

CYBER//LAB is a container-native cybersecurity intelligence and defensive security analysis platform that integrates **10 operational security tools** into a unified workstation interface backed by **FastAPI**, **Rust**, and **PostgreSQL 16**.

## Core Security Tools

| Code | Tool | Purpose |
| --- | --- | --- |
| 01 | **Network Scanner** | Authorised IP/CIDR discovery, TCP port scanning, service detection, history, and JSON/CSV export |
| 02 | **Password Analyzer** | In-memory entropy, distribution, pattern, and local dictionary strength assessment (never stored) |
| 03 | **Phishing Detector** | URL/domain/homograph and email header inspection with strict SSRF protection |
| 04 | **Log Analyzer** | Streaming log ingestion, parsing, anomaly detection, IP extraction, and timeline analysis |
| 05 | **File Integrity Monitor** | Streaming SHA-256 baseline creation and drift detection (new/modified/deleted) |
| 06 | **Mini SIEM** | Centralised security event ingestion, correlation rules (`SIEM-001`..`SIEM-005`), alert triage, and escalation |
| 07 | **Brute-Force Detector** | Defensive authentication log analysis with sliding windows and attempt thresholds |
| 08 | **Vulnerability Assessment** | Asset inventory, version/CVE intelligence matching, CVSS scoring, and remediation guidance |
| 09 | **Python Port Scanner** | Configurable bounded-concurrency TCP scanner with cancellation and detailed metadata |
| 10 | **Incident Response** | End-to-end incident lifecycle, SHA-256 evidence locker, timelines, checklists, and reporting |

## Additional Platform Capabilities

- **Live Security Dashboard (`/`)**: Real database-derived metrics, severity analytics, and 10-tool status grid (zero fabricated counts).
- **Reports & Analytics (`/reports`)**: Cross-tool findings explorer, Recharts visualisations, and persistent pure-Python **PDF 1.4**, **JSON**, **CSV**, and **Markdown** report exports.
- **Role-Based Access Control**: Argon2id password hashing, JWT access/refresh sessions, `admin` / `analyst` / `viewer` roles, and sanitized audit logging.
- **Hardened HTTP Boundary**: CSP, `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on auth and password-analyzer routes, and `Content-Length` payload enforcement.
- **Accessibility & Speed**: `React.lazy()` code-split routes, `ErrorBoundary`, skip-to-content link, `Ctrl+K` command palette, `?` shortcuts modal, and `G+D/S/I/R` chord navigation.

## Technology Stack

- **Frontend**: React 18, TypeScript (strict), Vite 6, Tailwind CSS 3, React Router 7, TanStack Query 5, Zustand 5, Zod, Recharts, Lucide React
- **Backend API**: Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PyJWT, Argon2id, Pytest, Ruff
- **Systems Engine**: Rust (Cargo workspace), Tokio, Axum 0.8, Serde, Tracing (`shared-core`, `network-engine`)
- **Database**: PostgreSQL 16 (portable SQLite support for local dev/tests without Docker)
- **Deployment**: Container-native OCI images via Docker Compose and Nginx reverse proxy

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — System architecture, service boundaries, and data model
- [documentation/API_REFERENCE.md](./documentation/API_REFERENCE.md) — Complete REST API reference
- [documentation/TOOLS_GUIDE.md](./documentation/TOOLS_GUIDE.md) — Operator usage and guardrails for all 10 tools
- [documentation/DEPLOYMENT.md](./documentation/DEPLOYMENT.md) — Production container deployment & migrations
- [SECURITY.md](./SECURITY.md) — Threat boundaries, responsible testing rules, and reporting policy
- [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md) — All 20 milestones and completion evidence
- [COMMIT_PLAN.md](./COMMIT_PLAN.md) — Exact 50-commit history tracker

## Local Development

```powershell
# Copy environment template
Copy-Item .env.example .env

# Run with Docker Compose (requires Docker)
docker compose up --build
```

Run all local verification suites (Frontend, Python, Rust) without Docker:

```powershell
.\scripts\test-all.ps1
```

## License & Responsible Use

Intended exclusively for defensive security analysis and explicitly authorised testing.
