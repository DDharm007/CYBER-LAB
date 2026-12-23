# Changelog

All notable changes to **CYBER//LAB** are documented in this file.

## [1.0.0] — 2026-12-23

Initial production release of **CYBER//LAB** ("EXPLORE. DETECT. INVESTIGATE. DEFEND."), a container-native defensive cybersecurity intelligence platform uniting 10 operational security tools inside a single cohesive workspace.

### Added — Core Platform
- **Monorepo Architecture**: React 18 + TypeScript (strict) + Vite 6 + Tailwind CSS 3 frontend, Python 3.12 + FastAPI + SQLAlchemy 2 + Alembic API, Rust Tokio + Axum worker (`shared-core`, `network-engine`), and PostgreSQL 16 (with SQLite portability for local tests).
- **Design System & App Shell**: Near-black workstation palette, 14 reusable UI primitives, collapsible responsive rail, `Ctrl+K` command palette, `?` keyboard shortcuts modal, skip-to-content link, `G+D/S/I/R` chord navigation, `ErrorBoundary`, and `React.lazy()` code-split routes.
- **Authentication, RBAC & Audit**: Argon2id password hashing, JWT access/refresh sessions, `admin` / `analyst` / `viewer` roles, active session management, and sanitized audit logs.
- **Live Security Dashboard**: Real database-derived metrics, severity analytics, and 10-tool status grid with truthful empty states.

### Added — 10 Operational Security Tools
1. **Network Scanner**: Authorised IP/CIDR discovery, Rust-accelerated TCP scanning with Python fallback, history, and JSON/CSV exports.
2. **Password Analyzer**: Strictly in-memory entropy, composition, pattern, and dictionary assessment plus CSPRNG generator (`Cache-Control: no-store`).
3. **Phishing Detector**: SSRF-guarded URL/domain/homograph and email header inspection with defanged non-clickable display and SIEM emission.
4. **Log Analyzer**: Streaming 4-format log parser, decoded web probe detection, timeline visualization, and export (`MAX_UPLOAD_BYTES` enforced).
5. **File Integrity Monitor**: Streaming SHA-256 baseline management via Rust/Python with path-traversal protection and `SIEM-004` drift alerts.
6. **Mini SIEM**: Event ingestion API, 5 correlation rules (`SIEM-001`..`SIEM-005`), alert triage, and one-click escalation to Incident Response.
7. **Brute-Force Detector**: Sliding-window failed-login analysis, password-spray detection, allowlists, and false-positive disposition.
8. **Vulnerability Assessment**: Asset inventory CVE matching against offline catalog + optional NVD v2.0 enrichment with confidence tiers and remediation guidance.
9. **Python Port Scanner**: Configurable bounded-concurrency TCP scanner with timeouts, rate delays, safe banners, progress, and cancellation.
10. **Incident Response**: `INC-YYYY-NNNN` lifecycle, SHA-256 evidence locker, investigation notes, checklists, timeline, and Markdown/JSON report exports.

### Added — Cross-Tool Integration, Reporting & Hardening
- Unified `/api/v1/platform/findings` and `/api/v1/platform/activity` feeds and one-click alert-to-incident escalation.
- Pure-Python **PDF 1.4**, **JSON**, **CSV**, and **Markdown** executive report generator (`/api/v1/reports/*`) and `/reports` Analytics UI.
- Hardened HTTP middleware: `Content-Security-Policy`, `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on auth/password routes, and `Content-Length` `413`/`400` payload guard.
- Rust `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`) and Vite vendor `manualChunks`.
- Container-native `docker-compose.prod.yml` (no default secrets, isolated internal network, read-only Rust filesystem, resource limits) and CI Alembic round-trip checks.
- Comprehensive docs (`ARCHITECTURE.md`, `documentation/API_REFERENCE.md`, `documentation/TOOLS_GUIDE.md`, `documentation/DEPLOYMENT.md`, `SECURITY.md`).

### Verification
- Frontend: TypeScript strict, ESLint, Vitest (`17` files / `25` tests), Vite production build (zero chunk warnings).
- Python API: Ruff (`backend/python` + `migrations`), Alembic `upgrade -> downgrade -> upgrade`, Pytest (`50` passed, including full E2E across all 10 tools).
- Rust Workspace: `cargo fmt --all -- --check`, `cargo test --workspace` (`10` passed).
