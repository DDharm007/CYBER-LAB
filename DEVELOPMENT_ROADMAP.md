# CYBER//LAB — Development Roadmap (20 Milestones)

| # | Milestone | Commits | Status | Acceptance Criteria | Evidence |
|---|---|---|---|---|---|
| 01 | Architecture and Repository Foundation | 01–03 | DONE | Monorepo initialized, React/TS/Vite, FastAPI/Python 3.12, Rust Cargo workspace, Docker Compose, Nginx, CI, tests passing | Frontend build+test (1), Python ruff+pytest (3), Rust cargo test (7); commits 01–03 |
| 02 | Design System and Application Shell | 04–05 | DONE | Exact color tokens, UI component library, responsive collapsible shell, `Ctrl+K` command palette, shell tests passing | 14 UI primitives, collapsible AppShell + CommandPalette, Vitest (8 passed), build clean; commits 04–05 |
| 03 | Authentication and User Management | 06–07 | DONE | Argon2id + JWT access/refresh, RBAC (`admin`/`analyst`/`viewer`), sessions, audit logs, protected routes, tests passing | Backend auth+RBAC+audit tests, frontend auth+protected-route tests, SettingsPage; commits 06–07 |
| 04 | PostgreSQL and Data Layer | 08–09 | DONE | SQLAlchemy 2 engine, Alembic initial migration (15 tables), PG DDL compilation test, repositories wired into auth, idempotent seed | All 15 tables PG DDL verified, Alembic upgrade/downgrade/upgrade PASS, SQLAlchemy auth/RBAC/audit persistence PASS; commits 08–09 |
| 05 | Security Dashboard | 10–11 | DONE | Real DB-derived metrics, severity analytics, recent scans/events, tool health status, truthful empty states | `/dashboard/overview`, `/analytics`, `/tool-status`, Recharts severity chart, 10-tool status grid; commits 10–11 |
| 06 | Network Scanner (Tool 01) | 12–14 | DONE | Authorized target validation, Rust/Python scanning engine, progress, history, JSON/CSV export, tests | Policy + Rust `network-engine` + Python fallback + real ephemeral TCP tests + UI workspace; commits 12–14 |
| 07 | Password Analyzer (Tool 02) | 15–16 | DONE | Entropy, length, distribution, patterns, local dictionary check, zero storage/logging, UI & tests | In-memory engine + CSPRNG generator + zero-persistence test + UI workspace; commits 15–16 |
| 08 | Phishing Detector (Tool 03) | 17–19 | DONE | URL/domain/homograph/email header analysis, SSRF guard, risk score, UI & tests | SSRF guard + URL + email engines + SIEM event emission + non-clickable UI; commits 17–19 |
| 09 | Log Analyzer (Tool 04) | 20–21 | DONE | Streaming upload/parse, format detection, failed login detection, IP extraction, timeline, export, tests | 4-format streaming parser + unquote probe detection + 413 limit + Recharts timeline UI; commits 20–21 |
| 10 | File Integrity Monitor (Tool 05) | 22–23 | DONE | Streaming SHA-256 hashing, baseline CRUD, drift detection (new/modified/deleted), worker integration, tests | Rust `integrity.rs` + Python fallback + SIEM drift alert + UI workspace; commits 22–23 |
| 11 | Mini SIEM (Tool 06) | 24–26 | DONE | Event ingestion API, normalized schema, correlation/detection rules, alert management, tests | Single/batch ingestion + 5 correlation rules (SIEM-001..005) + alert triage UI; commits 24–26 |
| 12 | Brute-Force Detector (Tool 07) | 27–28 | DONE | Failed-login aggregation, sliding windows, thresholds, false-positive marking, alert integration, tests | Brute-force/spray/distributed sliding-window engine + allowlist + false-positive UI; commits 27–28 |
| 13 | Vulnerability Assessment (Tool 08) | 29–31 | DONE | Asset inventory, version/CVE matching (NVD integration + local DB), CVSS severity, remediation reports, tests | Offline CVE catalog + optional NVD v2.0 + confidence tiers + UI workspace; commits 29–31 |
| 14 | Advanced Port Scanner (Tool 09) | 32–33 | PENDING | Configurable bounded concurrency, timeouts, cancellation, progress, detailed port results, exports, tests | — |
| 15 | Incident Response (Tool 10) | 34–36 | PENDING | Incident lifecycle, evidence attachments, timeline, containment/remediation checklists, report generation, tests | — |
| 16 | Cross-Tool Integration | 37–39 | PENDING | Shared event pipeline, unified findings/history, alert-to-incident escalation, common severity model, tests | — |
| 17 | Reporting and Data Visualisation | 40–41 | PENDING | PDF/CSV/JSON report generator, cross-tool analytical charts from real DB data, filters, tests | — |
| 18 | Advanced UI Polish and Accessibility | 42–43 | PENDING | Workspace refinement, responsive QA, keyboard shortcuts, ARIA/a11y checks, empty/loading/error states | — |
| 19 | Security, Performance and Quality Assurance | 44–46 | PENDING | Full test suites, security review (RBAC, SSRF, uploads, SQLi), concurrency & query/Rust perf tuning | — |
| 20 | Production Readiness and Release | 47–50 | PENDING | Complete docs, container deployment & CI verification, E2E validation of all 10 tools, v1.0.0 release | — |
