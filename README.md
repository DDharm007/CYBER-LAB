# CYBER//LAB

> **EXPLORE. DETECT. INVESTIGATE. DEFEND.**

CYBER//LAB is a container-native cybersecurity intelligence and defensive security analysis platform that integrates **10 operational security tools** into a unified workstation interface backed by **FastAPI**, **Rust**, and **PostgreSQL**.

## Core Security Tools

| Code | Tool | Purpose |
|---|---|---|
| 01 | **Network Scanner** | Authorised IP/CIDR discovery, TCP port scanning, service detection, history, and JSON/CSV export |
| 02 | **Password Analyzer** | In-memory entropy, distribution, pattern, and local dictionary strength assessment (never stored) |
| 03 | **Phishing Detector** | URL/domain/homograph and email header inspection with strict SSRF protection |
| 04 | **Log Analyzer** | Streaming log ingestion, parsing, anomaly detection, IP extraction, and timeline analysis |
| 05 | **File Integrity Monitor** | Streaming SHA-256 baseline creation and drift detection (new/modified/deleted) |
| 06 | **Mini SIEM** | Centralised security event ingestion, normalisation, correlation rules, and alert management |
| 07 | **Brute-Force Detector** | Defensive authentication log analysis with sliding windows and attempt thresholds |
| 08 | **Vulnerability Assessment** | Asset inventory, version/CVE intelligence matching, CVSS scoring, and remediation guidance |
| 09 | **Python Port Scanner** | Configurable bounded-concurrency TCP scanner with cancellation and detailed metadata |
| 10 | **Incident Response** | End-to-end incident lifecycle, evidence handling, timelines, checklists, and reporting |

## Technology Stack

- **Frontend**: React, TypeScript (strict), Vite, Tailwind CSS, React Router, TanStack Query, Zustand, Zod, Recharts, Lucide React
- **Backend API**: Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PyJWT, Argon2id, Pytest, Ruff
- **Systems Engine**: Rust (Cargo workspace), Tokio, Axum, Serde, Tracing (`shared-core`, `network-engine`)
- **Database**: PostgreSQL 16 (with SQLite compatibility for local testing without Docker)
- **Deployment**: Docker Compose, multi-stage OCI containers, Nginx reverse proxy

## Repository Structure

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete system diagram, service boundaries, and deployment model.

## Governance & Tracking

- [DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md) — 20 milestones and acceptance criteria
- [COMMIT_PLAN.md](./COMMIT_PLAN.md) — 50 sequential commit tracker
- [PROJECT_STATUS.md](./PROJECT_STATUS.md) — Live engineering status
- [SECURITY.md](./SECURITY.md) — Threat boundaries, responsible testing rules, and reporting policy

## Local Development

```powershell
# Copy environment template
Copy-Item .env.example .env

# Run with Docker Compose (requires Docker)
docker compose up --build
```

Without Docker installed locally, run the frontend (`frontend/`), Python API (`backend/python/`), and Rust engine (`backend/rust/`) directly using the helper scripts in `scripts/`.

## License & Responsible Use

Intended exclusively for defensive security analysis and explicitly authorised testing.
