<div align="center">

<img src="documentation/assets/branding/cyber-lab-banner.png" alt="CYBER//LAB — Advanced Cybersecurity Intelligence Platform" width="100%" />

# CYBER//LAB

**ADVANCED CYBERSECURITY INTELLIGENCE PLATFORM**

*EXPLORE. DETECT. INVESTIGATE. DEFEND.*

<br/>

![Release](https://img.shields.io/badge/release-v1.0.0-8B7CFF?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115.8-009688?style=flat-square&logo=fastapi&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-Tokio%20%2B%20Axum%200.8-DEA584?style=flat-square&logo=rust&logoColor=white)
![React](https://img.shields.io/badge/React-18.3-61DAFB?style=flat-square&logo=react&logoColor=090A0E)
![TypeScript](https://img.shields.io/badge/TypeScript-5.7%20Strict-3178C6?style=flat-square&logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Deploy-Container--Native-2496ED?style=flat-square&logo=docker&logoColor=white)

<br/>

[Product Demo](#product-demonstration) ·
[Platform Overview](#platform-overview) ·
[10 Security Tools](#ten-security-tools) ·
[Architecture](#system-architecture) ·
[Setup](#installation-and-local-setup) ·
[API Reference](#api-documentation) ·
[Database](#database-architecture) ·
[Security Model](#security-model)

</div>

---

## Introduction

**CYBER//LAB** is a unified, container-native cybersecurity intelligence and defensive security analysis platform that integrates **10 independent security tools** inside one cohesive workstation interface.

Security analysts, engineers, and cybersecurity students routinely juggle disconnected CLI utilities, spreadsheets, and single-purpose scripts—losing cross-tool visibility between reconnaissance, log triage, file integrity monitoring, CVE matching, SIEM correlation, and incident response. CYBER//LAB solves that fragmentation by connecting every engine through a shared **FastAPI** backend, a **Rust** high-concurrency worker (`shared-core` + `network-engine`), a **PostgreSQL 16** relational database (with SQLite portability for local development and tests), and a unified **Mini SIEM → Incident Response → Reporting** pipeline.

**Who it is built for**
- **Security engineers & SOC analysts** performing authorised internal assessments, log investigations, integrity verification, and structured incident triage.
- **Developers** evaluating defensive security architecture across React/TypeScript, Python/FastAPI, Rust/Tokio/Axum, and SQLAlchemy 2/Alembic.
- **Cybersecurity students** learning how each defensive capability works end to end via real APIs, verified workflows, and live database-backed telemetry.

**What sets CYBER//LAB apart**
- **Zero fabricated telemetry** — every dashboard metric, chart, SIEM alert, finding, and PDF/JSON/CSV/Markdown report derives strictly from real database rows or live engine execution.
- **Multi-language service boundary** — Python orchestrates analytical engines and mature libraries; Rust handles CIDR authorization policy, bounded TCP scanning, and streaming SHA-256 hashing over an internal token-authenticated HTTP boundary.
- **Defence-by-default guardrails** — explicit target confirmation checkboxes, CIDR allowlists, cloud-metadata blocklists, SSRF protection, path-traversal rejection, in-memory-only password analysis, Argon2id + JWT RBAC, and hardened HTTP response headers.

| Project Attribute | Value |
| --- | --- |
| **Repository** | `https://github.com/DDharm007/CYBER-LAB` |
| **Maintainer** | `DDharm007` |
| **Release** | `v1.0.0` (annotated Git tag) |
| **Milestones** | `20 / 20` completed ([DEVELOPMENT_ROADMAP.md](./DEVELOPMENT_ROADMAP.md)) |
| **Commit History** | `50` sequential implementation commits + documentation commit ([COMMIT_PLAN.md](./COMMIT_PLAN.md)) |
| **Deployment Model** | Container-native OCI images via Docker Compose & Nginx (no serverless runtime) |
| **Default Branch** | `main` |

---

## Table of Contents

- [Product Demonstration](#product-demonstration)
- [Platform Overview](#platform-overview)
- [Ten Security Tools](#ten-security-tools)
  - [Tool 01 — Network Scanner](#tool-01--network-scanner)
  - [Tool 02 — Password Analyzer](#tool-02--password-analyzer)
  - [Tool 03 — Phishing Detector](#tool-03--phishing-detector)
  - [Tool 04 — Log Analyzer](#tool-04--log-analyzer)
  - [Tool 05 — File Integrity Monitor](#tool-05--file-integrity-monitor)
  - [Tool 06 — Mini SIEM](#tool-06--mini-siem)
  - [Tool 07 — Brute-Force Detector](#tool-07--brute-force-detector)
  - [Tool 08 — Vulnerability Assessment](#tool-08--vulnerability-assessment)
  - [Tool 09 — Python Port Scanner](#tool-09--python-port-scanner)
  - [Tool 10 — Incident Response](#tool-10--incident-response)
- [System Architecture](#system-architecture)
- [Technology Stack](#technology-stack)
- [Project Directory Structure](#project-directory-structure)
- [Installation and Local Setup](#installation-and-local-setup)
- [Environment Configuration](#environment-configuration)
- [API Documentation](#api-documentation)
- [Database Architecture](#database-architecture)
- [Testing and Quality Assurance](#testing-and-quality-assurance)
- [Security Model](#security-model)
- [Development Roadmap](#development-roadmap)
- [Contribution Guidelines](#contribution-guidelines)
- [License and Acknowledgements](#license-and-acknowledgements)

---

## Product Demonstration

All visuals and recordings below were captured directly from the live running CYBER//LAB `v1.0.0` application using headless Chromium (Playwright) against real FastAPI, Rust `network-engine`, and SQLite/SQLAlchemy services. All targets, URLs, logs, and passwords are strictly synthetic (`127.0.0.1`, RFC 5737 documentation IPs `198.51.100.10` / `203.0.113.55`, RFC 2606 `.example`/`.invalid` domains, and the synthetic test password `Summer2024!`).

<div align="center">
  <img src="documentation/assets/demonstrations/cyber-lab-overview.gif" alt="CYBER//LAB Live Platform Walkthrough" width="100%" />
  <br/>
  <sub><i>Live walkthrough navigating Security Dashboard → Network Scanner → Phishing Detector → Mini SIEM → Incident Response → Reports &amp; Analytics.</i></sub>
</div>

<br/>

### Recorded Video Demonstrations (H.264 MP4, 1280×800)

| Module | Recording | Screenshot | Demonstrates |
| --- | --- | --- | --- |
| **Security Dashboard** | [dashboard-demo.mp4](documentation/assets/demonstrations/dashboard-demo.mp4) | [dashboard-overview.png](documentation/assets/screenshots/dashboard-overview.png) | Live DB metrics, severity chart, active incidents, 10-tool status grid |
| **Tool 01 — Network Scanner** | [network-scanner-demo.mp4](documentation/assets/demonstrations/network-scanner-demo.mp4) | [network-scanner.png](documentation/assets/screenshots/network-scanner.png) | Authorised scan on `127.0.0.1` ports `5173,8000,8090` via `rust-network-engine` |
| **Tool 02 — Password Analyzer** | [password-analyzer-demo.mp4](documentation/assets/demonstrations/password-analyzer-demo.mp4) | [password-analyzer.png](documentation/assets/screenshots/password-analyzer.png) | In-memory entropy, dictionary match, SHA-256 vs Argon2id crack estimates |
| **Tool 03 — Phishing Detector** | [phishing-detector-demo.mp4](documentation/assets/demonstrations/phishing-detector-demo.mp4) | [phishing-detector.png](documentation/assets/screenshots/phishing-detector.png) | SSRF-safe URL inspection returning `62/100 HIGH` and defanged output |
| **Tool 04 — Log Analyzer** | [log-analyzer-demo.mp4](documentation/assets/demonstrations/log-analyzer-demo.mp4) | [log-analyzer.png](documentation/assets/screenshots/log-analyzer.png) | Parsing SSH + URL-encoded SQLi/traversal logs with timeline & findings |
| **Tool 05 — File Integrity Monitor** | [file-integrity-demo.mp4](documentation/assets/demonstrations/file-integrity-demo.mp4) | [file-integrity.png](documentation/assets/screenshots/file-integrity.png) | Creating a SHA-256 baseline, mutating/adding files, detecting real drift |
| **Tool 06 — Mini SIEM** | [siem-demo.mp4](documentation/assets/demonstrations/siem-demo.mp4) | [siem.png](documentation/assets/screenshots/siem.png) | Live ingested event timeline, correlated alerts, escalation to Incident Response |
| **Tool 07 — Brute-Force Detector** | [brute-force-demo.mp4](documentation/assets/demonstrations/brute-force-demo.mp4) | [brute-force-detector.png](documentation/assets/screenshots/brute-force-detector.png) | Sliding-window SSH failure burst detection for `203.0.113.55` |
| **Tool 08 — Vulnerability Assessment** | [vulnerability-assessment-demo.mp4](documentation/assets/demonstrations/vulnerability-assessment-demo.mp4) | [vulnerability-assessment.png](documentation/assets/screenshots/vulnerability-assessment.png) | Matching `edge-gw-01` / `openssh 8.9p1` to confirmed CVEs & CVSS scores |
| **Tool 09 — Python Port Scanner** | [port-scanner-demo.mp4](documentation/assets/demonstrations/port-scanner-demo.mp4) | [port-scanner.png](documentation/assets/screenshots/port-scanner.png) | Bounded-concurrency asyncio TCP scan with latency and banner controls |
| **Tool 10 — Incident Response** | [incident-response-demo.mp4](documentation/assets/demonstrations/incident-response-demo.mp4) | [incident-response.png](documentation/assets/screenshots/incident-response.png) | Escalated `INC-2026-0001` with SHA-256 evidence locker & timeline note |

---

## Platform Overview

CYBER//LAB uses a near-black workstation design system (`#090A0E` canvas, `#101219` surface, `#171A24` elevated, `#272A35` border, `#8B7CFF` accent, `#36C991` success, `#E6AD58` warning, `#F06A72` critical) built around a collapsible, keyboard-accessible shell:

- **Main Navigation Rail**: Organises the **Security Dashboard**, all 10 tools grouped into **Operations**, **Recon & Assets**, and **Detection & Forensics**, plus **Reports** (`/reports`) and **Settings** (`/settings`). Collapses to icon mode on desktop and becomes a slide-over drawer on mobile.
- **Global Header Bar**: Shows breadcrumb location, `Ctrl+K` **Command Palette** trigger, `?` **Keyboard Shortcuts** modal trigger, live **`Operational` / `Degraded` / `API Offline`** health probe (checking both database and Rust worker), signed-in username + RBAC role badge, and sign-out button.
- **Keyboard Workflows**: `Ctrl+K` searches tools and pages; `?` opens the shortcut reference; navigation chords `G D` (Dashboard), `G S` (Mini SIEM), `G I` (Incidents), and `G R` (Reports) jump instantly without firing inside editable inputs. A skip-to-main-content link supports screen readers and keyboard-only users.
- **Resilience & Code Splitting**: Every route is wrapped in `ErrorBoundary` and `React.lazy()` + `<Suspense>` skeleton fallbacks so individual tool chunks load at 5–10 kB each.
- **Security Dashboard (`/`)**: Queries `/api/v1/dashboard/overview`, `/analytics`, and `/tool-status` for real counts (`total_scans`, `open_threats`, `vulnerability_findings`, `active_incidents`), severity bar chart, open incidents list, recent operations table, and live 10-tool module availability (`Database: online · Rust Engine: online`).

<div align="center">
  <img src="documentation/assets/screenshots/dashboard-overview.png" alt="CYBER//LAB Security Dashboard populated with live tool telemetry" width="100%" />
  <br/>
  <sub><i>Live Security Dashboard displaying real database telemetry generated by running all 10 tools during verification (12 operations, 3 open threats, 4 vulnerabilities, 1 active incident, 10/10 modules READY).</i></sub>
</div>

<br/>

- **Reports & Analytics (`/reports`)**: Aggregates unified findings across tools (`/api/v1/platform/findings`), filters by severity and source tool, renders Recharts severity and tool-volume charts, archives snapshots in PostgreSQL, and exports **PDF 1.4**, **JSON**, **CSV**, and **Markdown** reports through a pure-Python report generator.

<div align="center">
  <img src="documentation/assets/screenshots/reports-analytics.png" alt="CYBER//LAB Reports and Analytics Workspace" width="100%" />
  <br/>
  <sub><i>Reports &amp; Analytics workspace showing live cross-tool Recharts visualisations, Executive PDF report generation, multi-format download buttons, and the unified findings table.</i></sub>
</div>

---

## Ten Security Tools

Every tool below is independently implemented in `backend/python/app/engines/`, exposed under `/api/v1/tools/`, tested in Pytest and Vitest, and integrated into the shared application shell.

---

### Tool 01 — Network Scanner

- **Tool Number**: `TOOL 01` · **Route**: `/tools/network-scanner` · **Category**: Recon & Assets
- **Purpose**: Discover authorised hosts and open TCP ports across private or allowlisted CIDR ranges with service identification, scan history, and JSON/CSV exports.
- **Security Problem Solved**: Eliminates unguarded, ad-hoc port scanning by enforcing explicit target authorisation, CIDR allowlists, cloud-metadata blocklists, and bounded concurrency before a single packet is sent.
- **Key Capabilities**: IP/CIDR validation, port presets and custom ranges, bounded concurrency (1–64), configurable timeout, Rust-accelerated TCP engine with automatic Python asyncio fallback, state filtering (`open`/`closed`/`filtered`), persistent history, and JSON/CSV export.
- **How It Works**: Validates input against `target_policy.py` and `ALLOWED_SCAN_CIDRS`. When the Rust worker (`network-engine`) is reachable, Python forwards the validated request over `X-Internal-Token` to `POST /internal/scan/tcp`; otherwise it falls back cleanly to Python's bounded scanner and records which engine ran.
- **Step-by-Step Usage**:
  1. Open **Network Scan (`01`)** in the navigation rail.
  2. Enter an authorised target IP or CIDR (e.g., `127.0.0.1` or `192.168.1.0/24`).
  3. Select a port preset or enter custom ports (e.g., `5173,8000,8090`).
  4. Configure timeout (ms) and concurrency (1–64).
  5. Check **I confirm explicit authorisation to scan this target**.
  6. Click **Run Authorised Scan** and review discovered hosts, open ports, latency, and engine badge.
  7. Filter by state or export results as **JSON** or **CSV**.
- **Input Requirements**: Valid IPv4/IPv6 address or CIDR (max `/24`, 256 hosts) inside `ALLOWED_SCAN_CIDRS`; `authorization_confirmed: true`; port list/range.
- **Processing Workflow**: Parse target → enforce allowlist + metadata blocklist → dispatch to Rust `network-engine` (or Python fallback) → map well-known services → persist `scan_sessions`, `scan_targets`, `scan_results` → return summary + rows.
- **Output Explanation**: KPI cards report host count, open ports, closed ports, duration (ms), and engine used (`rust-network-engine` or Python fallback); table displays host, port/protocol, state, service name, latency, and risk tag.

```mermaid
flowchart TD
    A["Target Input (IP / CIDR + Ports)"] --> B["Target Validation (target_policy / shared-core)"]
    B --> C{"Rust Engine Online?"}
    C -- Yes --> D["Rust network-engine (/internal/scan/tcp)"]
    C -- No --> E["Python Bounded Asyncio Fallback"]
    D --> F["Service Identification & Result Processing"]
    E --> F
    F --> G["PostgreSQL (scan_sessions, scan_targets, scan_results)"]
    G --> H["Frontend Results & JSON / CSV Export"]
```

<div align="center">
  <img src="documentation/assets/screenshots/network-scanner.png" alt="Tool 01 Network Scanner live results on 127.0.0.1" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/network-scanner-demo.mp4">network-scanner-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (<code>GET /api/v1/tools/network-scanner/scans</code>)</summary>

```json
{
  "id": "e80934f9-e159-45a8-b9b9-4378f036af3a",
  "status": "completed",
  "target": "127.0.0.1",
  "engine_used": "rust-network-engine",
  "open_count": 3,
  "total_checked": 3,
  "summary": {
    "target": "127.0.0.1",
    "engine_used": "rust-network-engine",
    "host_count": 1,
    "open_count": 3,
    "closed_count": 0,
    "filtered_count": 0,
    "total_checked": 3,
    "duration_ms": 285.19
  }
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/network-scanner/validate`, `POST /scan`, `GET /scans`, `GET /scans/{scan_id}`, `GET /scans/{scan_id}/export?format=json|csv`
- **Technologies Used**: Python `asyncio`, FastAPI, SQLAlchemy 2, Rust `tokio`, `axum`, `ipnet`, `shared-core`, `network-engine`, React, TanStack Query.
- **Limitations**: TCP connect scans only (no raw SYN/UDP scans); IPv4 CIDR expansion capped at `/24` (256 hosts); service identification uses port/banner heuristics rather than active fingerprint probes.
- **Security Considerations**: Scanning public or third-party infrastructure without written permission is prohibited. Cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) are unconditionally blocked in both Python and Rust. Requires `scans:execute` RBAC permission.

---

### Tool 02 — Password Analyzer

- **Tool Number**: `TOOL 02` · **Route**: `/tools/password-analyzer` · **Category**: Recon & Assets
- **Purpose**: Evaluate password strength, entropy, character composition, predictable patterns, and local dictionary matches—and generate strong passwords using CSPRNG.
- **Security Problem Solved**: Helps users and security teams audit password hygiene without sending sensitive secrets to third-party breach APIs, writing them to logs, or storing them in a database.
- **Key Capabilities**: Pool-size & Shannon entropy estimation, composite 0–100 score, local dictionary & l33tspeak/year pattern detection (`common_passwords.txt`), SHA-256 fast-GPU vs Argon2id crack-time estimates, character distribution breakdown, actionable weaknesses/suggestions, and CSPRNG password generator (`secrets` module, 12–64 chars).
- **How It Works**: Receives candidate password over `/api/v1/tools/password-analyzer/analyze`, runs pure in-memory analysis in `password_analyzer.py`, returns structured metrics with `Cache-Control: no-store` and `Pragma: no-cache`, and discards the raw string immediately.
- **Step-by-Step Usage**:
  1. Open **Passwords (`02`)**.
  2. Enter a candidate password (masked by default; eye button toggles visibility, trash button clears).
  3. Click **Analyze Strength**.
  4. Review composite score, entropy bits, dictionary check, crack-time estimates, character distribution, weaknesses, and recommendations.
  5. Optionally generate a strong password (configure length 12–64 and symbol toggle) and click **Generate Strong Password**.
- **Input Requirements**: Non-empty string (1–128 characters). Generator accepts length `12–64` and `include_symbols` boolean.
- **Processing Workflow**: In-memory request → length/pool/Shannon entropy → strip trailing digits/symbols before l33tspeak normalisation → check local dictionary + date/sequence patterns → estimate offline crack times → return JSON with `no-store`.
- **Output Explanation**: Rating (`very_weak` to `strong`), score (`0–100`), entropy bits, dictionary match badge, dual crack-time estimates (`fast_gpu_sha256` and `hardened_argon2id`), character distribution, weakness list, and suggestions.

```mermaid
flowchart TD
    A["Password Input (Masked UI)"] --> B["Secure Validation (max 128 chars)"]
    B --> C["In-Memory Analysis Engine (No DB / No Logs)"]
    C --> D["Entropy, Dictionary & Pattern Checks"]
    D --> E["Strength Score & Crack-Time Estimates"]
    E --> F["Recommendations + Cache-Control: no-store"]
```

<div align="center">
  <img src="documentation/assets/screenshots/password-analyzer.png" alt="Tool 02 Password Analyzer evaluating synthetic password Summer2024!" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/password-analyzer-demo.mp4">password-analyzer-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (<code>POST /api/v1/tools/password-analyzer/analyze</code> with synthetic <code>"Summer2024!"</code>)</summary>

```json
{
  "score": 0,
  "strength": "very_weak",
  "length": 11,
  "pool_size": 95,
  "entropy_bits": 34.0,
  "shannon_entropy_bits": 34.05,
  "character_distribution": {
    "lowercase": 5,
    "uppercase": 1,
    "digits": 4,
    "symbols": 1
  },
  "crack_time_estimates": {
    "fast_gpu_sha256": "2 seconds",
    "hardened_argon2id": "19.9 days"
  },
  "weaknesses": [
    "Moderate length (8–11 characters); below modern 12+ recommendation.",
    "Predictable l33tspeak or suffix variant of a common dictionary word.",
    "Contains a 4-digit year pattern (common guess target)."
  ],
  "dictionary_match": true
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/password-analyzer/analyze`, `POST /api/v1/tools/password-analyzer/generate`
- **Technologies Used**: Python `math`, `re`, `secrets`, bundled local `common_passwords.txt`, FastAPI, Pydantic v2, React.
- **Limitations**: Uses a bundled local dictionary rather than multi-gigabyte external breach dumps; crack-time estimates are heuristic models assuming standard offline attack rates.
- **Security Considerations**: Submitted passwords are **never** written to PostgreSQL/SQLite, **never** logged, and **never** transmitted externally. Verified by automated zero-persistence assertions in `test_password_analyzer.py` and `test_e2e_platform.py`. Responses enforce `Cache-Control: no-store`.

---

### Tool 03 — Phishing Detector

- **Tool Number**: `TOOL 03` · **Route**: `/tools/phishing-detector` · **Category**: Detection & Forensics
- **Purpose**: Safely analyse suspicious URLs, domains, punycode/homograph indicators, redirects, email headers (`SPF`/`DKIM`/`DMARC`/`Reply-To` mismatch), and attachment names.
- **Security Problem Solved**: Analysts need to triage suspicious links and emails without accidentally visiting malicious sites or exposing the backend to SSRF against internal networks or cloud metadata services.
- **Key Capabilities**: URL parsing and normalisation, unencrypted HTTP flag, deep subdomain nesting, IP-based URL detection, brand lookalike/l33tspeak & homograph detection, optional SSRF-guarded redirect tracing (max 5 hops, HEAD requests), email header spoofing & dangerous double-extension attachment checks, explainable weighted risk score (`0–100`), history, and automatic SIEM event emission.
- **How It Works**: `ssrf_guard.py` validates schemes (`http`/`https` only) and resolves hostnames against private/loopback/link-local/cloud-metadata blocklists before any optional outbound HEAD request. `phishing_url.py` and `phishing_email.py` score indicators deterministically and feed high-risk detections into Mini SIEM (`SIEM-003` fires on 2+ high-risk events within 30 minutes).
- **Step-by-Step Usage**:
  1. Open **Phishing (`03`)**.
  2. Choose **URL Analysis** or **Email Analysis**.
  3. Paste a suspicious URL (e.g., `http://paypa1.login.verify.example.invalid/account`) or raw headers/body/attachments.
  4. Optionally enable **Trace redirect chain safely** for live SSRF-guarded HEAD tracing.
  5. Click **Inspect URL** or **Analyze Email**.
  6. Review the risk score, `SSRF SAFE` indicator, weighted threat indicators, and defanged non-clickable URL output.
- **Input Requirements**: URL string (`http://` or `https://`) or email headers/subject/body/comma-separated attachment names.
- **Processing Workflow**: Validate input → SSRF IP/hostname guard → URL/header/body/attachment indicator extraction → weighted risk scoring (`0–100`) → persist scan session → emit SIEM event when high risk → render defanged non-clickable result.
- **Output Explanation**: Risk badge (`low`/`medium`/`high`/`critical`), numerical score, copyable non-clickable URL, `SSRF SAFE` indicator, and itemized threat indicator table showing severity, rule code, description, and weight.

```mermaid
flowchart TD
    A["Suspicious URL / Email"] --> B["Input Validation & SSRF Guard"]
    B --> C["URL / Header / Attachment Parser"]
    C --> D["Threat Indicator Analysis"]
    D --> E["Weighted Risk Classification (0–100)"]
    E --> F["Explainable Findings (Non-Clickable UI)"]
    E --> G["Mini SIEM Ingestion (SIEM-003)"]
```

<div align="center">
  <img src="documentation/assets/screenshots/phishing-detector.png" alt="Tool 03 Phishing Detector inspecting safe synthetic URL" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/phishing-detector-demo.mp4">phishing-detector-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (Safe synthetic URL on RFC 2606 <code>.invalid</code> domain)</summary>

```json
{
  "kind": "url",
  "target": "paypa1.login.verify.example.invalid",
  "risk_score": 62,
  "risk_level": "high",
  "siem_event_emitted": "phishing.url_detected",
  "correlated_alert_rule": "SIEM-003 (2 high-risk phishing detections within 30 minutes)"
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/phishing-detector/analyze-url`, `POST /analyze-email`, `GET /history`
- **Technologies Used**: Python `urllib.parse`, `ipaddress`, `socket`, `httpx`, `re`, FastAPI, SQLAlchemy 2, React.
- **Limitations**: Heuristic/indicator-based scoring; does not execute JavaScript inside a headless sandbox or query commercial threat-feed blocklists.
- **Security Considerations**: Never renders analysed URLs as clickable `<a>` anchors (verified by Vitest). Redirect tracing blocks loopback, RFC 1918 private networks, multicast, reserved ranges, and cloud metadata endpoints. Requires `tools:use`.

---

### Tool 04 — Log Analyzer

- **Tool Number**: `TOOL 04` · **Route**: `/tools/log-analyzer` · **Category**: Detection & Forensics
- **Purpose**: Ingest, parse, normalise, and investigate uploaded or pasted system, web server, and authentication logs to surface attacks, failed logins, top source IPs, and event timelines.
- **Security Problem Solved**: Raw server logs are noisy and often hide encoded payloads (e.g., `UNION%20SELECT`) or multi-line brute-force activity across thousands of entries.
- **Key Capabilities**: Streaming chunked file upload (64 KB chunks, capped at `MAX_UPLOAD_BYTES` → HTTP `413`), raw text paste mode, automatic format detection (`syslog`, Nginx/Apache combined, `jsonl`, `generic`), URL-decoding (`unquote`) before rule matching, timestamp normalisation, failed-login & SQLi/traversal/XSS probe detection, IP frequency extraction, Recharts UTC hourly timeline, severity/text filters, history, and JSON/CSV export.
- **How It Works**: Streams lines through `log_analyzer.py`, normalises timestamps into UTC buckets, applies detection rules on decoded text, stores results in `scan_sessions` / `scan_results`, and forwards high/critical finding counts to Mini SIEM.
- **Step-by-Step Usage**:
  1. Open **Log Analysis (`04`)**.
  2. Choose **File Upload** (up to 10 MB default) or **Paste Raw Logs**.
  3. Provide an analysis label (e.g., `pasted-auth.log`) and log content.
  4. Click **Analyze Log** or **Analyze Text**.
  5. Review parsed lines, suspicious events, failed logins, unique IPs, event timeline, and filterable findings table.
  6. Export structured findings as **JSON** or **CSV**.
- **Input Requirements**: Uploaded log file (`≤ MAX_UPLOAD_BYTES`, default 10 MB) or pasted multi-line text.
- **Processing Workflow**: Validate size → stream/chunk lines → detect format → normalise timestamps & decode URL encodings → run detection rules → aggregate IPs & timeline buckets → persist + notify SIEM.
- **Output Explanation**: Top metrics show parsed lines, detected format, suspicious events, failed logins, and unique IPs. Below render the hourly timeline bar chart, top IPs, and searchable/filterable finding rows.

```mermaid
flowchart TD
    A["Log File / Raw Text"] --> B["Size & Input Validation (413 Guard)"]
    B --> C["Streaming Parser (4 Formats)"]
    C --> D["Timestamp Normalisation & URL Decode"]
    D --> E["Detection Rules (SSH / SQLi / Traversal)"]
    E --> F["Timeline, Top IPs & JSON/CSV Export"]
    E --> G["Mini SIEM (logs.high_severity_findings)"]
```

<div align="center">
  <img src="documentation/assets/screenshots/log-analyzer.png" alt="Tool 04 Log Analyzer detecting SSH failures and web probes" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/log-analyzer-demo.mp4">log-analyzer-demo.mp4</a></sub>
</div>

<details>
<summary><b>Sanitised Input Sample &amp; Verified Output</b> (RFC 5737 <code>198.51.100.10</code>)</summary>

```text
Dec 23 10:00:01 web01 sshd[101]: Failed password for invalid user admin from 198.51.100.10 port 51234 ssh2
Dec 23 10:00:04 web01 sshd[102]: Failed password for root from 198.51.100.10 port 51235 ssh2
198.51.100.10 - - [23/Dec/2026:10:00:06 +0000] "GET /?q=UNION%20SELECT HTTP/1.1" 403 9
198.51.100.10 - - [23/Dec/2026:10:00:08 +0000] "GET /../../etc/passwd HTTP/1.1" 403 9
```

```json
{
  "source_name": "pasted-auth.log",
  "detected_format": "syslog",
  "total_lines": 4,
  "parsed_lines": 4,
  "failed_logins": 2,
  "suspicious_events": 4,
  "unique_ips": 1,
  "severity_counts": { "medium": 2, "high": 2 },
  "rule_counts": {
    "FAILED_LOGIN": 2,
    "SQL_INJECTION_PROBE": 1,
    "PATH_TRAVERSAL": 1
  },
  "top_ips": [{ "ip": "198.51.100.10", "count": 4 }]
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/log-analyzer/analyze` (multipart), `GET /history`, `GET /analyses/{analysis_id}`, `GET /analyses/{analysis_id}/export?format=json|csv`
- **Technologies Used**: Python `re`, `json`, `urllib.parse.unquote`, `csv`, FastAPI `UploadFile`, Recharts, React.
- **Limitations**: Rule-based pattern matching (not ML anomaly detection); mixed-format excerpts classify under the dominant format (`syslog` above).
- **Security Considerations**: Enforces server-side `MAX_UPLOAD_BYTES` with HTTP `413` on both `Content-Length` and streaming chunk count; never executes uploaded content. Requires `tools:use`.

---

### Tool 05 — File Integrity Monitor

- **Tool Number**: `TOOL 05` · **Route**: `/tools/file-integrity` · **Category**: Recon & Assets
- **Purpose**: Generate cryptographic SHA-256 directory baselines and detect unauthorised file modifications, additions, and deletions.
- **Security Problem Solved**: Detects silent configuration tampering, injected files, or deleted security policies on authorised host directories.
- **Key Capabilities**: Baseline creation/selection/deletion, streaming 64 KB SHA-256 hashing via Rust `network-engine` (`/internal/integrity/hash`) with Python fallback, symlink skipping, canonical path-traversal blocking, drift diff (`unchanged`/`modified`/`added`/`deleted`), copyable SHA-256 digests, change history, and automatic `SIEM-004` drift alerts.
- **How It Works**: Walks the target directory safely (skipping symlinks), hashes files in 64 KB chunks using Rust `shared-core::hashing` (or Python `hashlib.sha256` fallback), stores rows in `integrity_records`, diffs subsequent verifications against the stored baseline, and emits `integrity.drift_detected` to Mini SIEM whenever drift count > 0.
- **Step-by-Step Usage**:
  1. Open **File Integrity (`05`)**.
  2. Enter a baseline name (e.g., `etc-policy-demo`) and authorised directory path.
  3. Click **Generate Baseline** — note the toast confirming engine used (`rust-network-engine` or Python fallback).
  4. After changes occur (or during verification), select the baseline, confirm the directory path, and click **Verify Integrity**.
  5. Inspect `Unchanged`, `Modified`, `Added`, and `Deleted` counters plus per-file SHA-256 hashes and the **Change History** tab.
- **Input Requirements**: Baseline name (alphanumeric/hyphens/underscores) and authorised directory path containing no `..` traversal segments (restricted to `FIM_ALLOWED_ROOTS` when configured).
- **Processing Workflow**: Canonicalise path → check traversal & `FIM_ALLOWED_ROOTS` → Rust/Python streaming SHA-256 hash → store baseline in `integrity_records` → compare hashes on verify → emit `SIEM-004` alert on drift.
- **Output Explanation**: Drift summary cards show unchanged, modified, added, and deleted file counts alongside the active engine, previous/new SHA-256 hashes, and copy buttons.

```mermaid
flowchart TD
    A["Authorised Directory Selection"] --> B["Path & Traversal Validation"]
    B --> C["SHA-256 Streaming Hashing (Rust / Python)"]
    C --> D["Baseline Storage (integrity_records)"]
    D --> E["Subsequent Verification Comparison"]
    E --> F["Drift Detection (Modified / Added / Deleted)"]
    F --> G["Integrity Report & SIEM-004 Alert"]
```

<div align="center">
  <img src="documentation/assets/screenshots/file-integrity.png" alt="Tool 05 File Integrity Monitor detecting real SHA-256 drift via rust-network-engine" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/file-integrity-demo.mp4">file-integrity-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (Baseline drift emitted to Mini SIEM)</summary>

```json
{
  "source_tool": "file-integrity",
  "event_type": "integrity.drift_detected",
  "severity": "high",
  "rule_id": "SIEM-004",
  "message": "Baseline 'demo-policy-baseline' drift: 1 modified, 1 added, 0 deleted"
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/file-integrity/baselines`, `GET /baselines`, `POST /baselines/{baseline_name}/verify`, `GET /baselines/{baseline_name}/history`, `DELETE /baselines/{baseline_name}`
- **Technologies Used**: Rust `sha2`, `hex`, `network-engine` (`integrity.rs`), Python `hashlib`, `pathlib`, SQLAlchemy 2, React.
- **Limitations**: Requires persistent container/host filesystem access (not suited for ephemeral serverless storage). Verification is manually triggered or driven by an external scheduler/worker.
- **Security Considerations**: Rejects `..` path traversal, skips symlinks, and enforces `FIM_ALLOWED_ROOTS` in production. Requires `tools:use`.

---

### Tool 06 — Mini SIEM

- **Tool Number**: `TOOL 06` · **Route**: `/tools/siem` · **Category**: Operations
- **Purpose**: Centralise security events from all integrated CYBER//LAB tools (and direct API ingestion), evaluate deterministic correlation rules, triage alerts, and escalate directly into Incident Response.
- **Security Problem Solved**: Individual tool findings lack correlation—isolated phishing hits, log anomalies, integrity drift, and brute-force bursts become actionable only when unified on one timeline and correlated into incidents.
- **Key Capabilities**: Single and batch event ingestion API, normalised schema (`source_tool`, `event_type`, `severity`, `source_ip`, `actor`, `payload`), 5 built-in correlation rules (`SIEM-001`..`SIEM-005`), UTC hourly event timeline (Recharts), alert triage status dropdown (`open`, `acknowledged`, `investigating`, `false_positive`, `resolved`), one-click **Escalate** to Incident Response (attaching alert JSON as SHA-256-hashed evidence), rules browser, and manual event ingestion tab.
- **How It Works**: `ingest_and_correlate()` in `siem_correlation.py` persists each normalised `SecurityEvent` and evaluates active correlation rules over recent time windows, inserting `DetectedThreat` alerts when conditions trigger. Clicking **Escalate** executes `POST /api/v1/tools/siem/alerts/{alert_id}/escalate`, creating an `INC-YYYY-NNNN` incident, attaching the alert payload as hashed evidence, and moving the alert status to `investigating`.
- **Step-by-Step Usage**:
  1. Open **Mini SIEM (`06`)** to see real metrics (`Total Events`, `Open Alerts`, `Critical Alerts`, `Active Rules`) and the hourly event timeline.
  2. Switch between **Alerts**, **Events**, **Rules**, and **Ingest Event** tabs.
  3. Filter alerts by severity or inspect correlated rule IDs (`SIEM-003`, `SIEM-004`, `BF-CREDENTIAL_B`).
  4. Update alert status inline or click **Escalate** to open a tracked incident with forensic evidence.
  5. Use **Ingest Event** to submit a custom normalised event and immediately trigger correlation.
- **Input Requirements**: Event JSON (`source_tool`, `event_type`, `severity`, `message`, optional `source_ip`, `actor`, `payload`).
- **Processing Workflow**: Tool / API event → normalisation → DB write (`security_events`) → correlation rule evaluation → alert creation (`detected_threats`) → triage / one-click escalation to `incidents`.
- **Output Explanation**: Top KPI row reports live event/alert/rule counts; Recharts displays hourly UTC volume; Alerts tab surfaces severity badge, rule ID, message, source IP, status selector, and **Escalate** button.

```mermaid
flowchart TD
    A["Security Event Sources (Tools 03, 04, 05, 07, 08 & API)"] --> B["Event Ingestion Pipeline"]
    B --> C["Normalisation (security_events)"]
    C --> D["Correlation Engine (siem_correlation.py)"]
    D --> E["Detection Rules (SIEM-001..005)"]
    E --> F["Alerts (detected_threats)"]
    F --> G["One-Click Escalate -> Incident Response"]
```

<div align="center">
  <img src="documentation/assets/screenshots/siem.png" alt="Tool 06 Mini SIEM with real correlated cross-tool alerts" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/siem-demo.mp4">siem-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (<code>GET /api/v1/tools/siem/metrics</code> &amp; <code>/alerts</code>)</summary>

```json
{
  "total_events": 7,
  "open_alerts": 3,
  "critical_alerts": 0,
  "source_counts": {
    "brute-force": 1,
    "file-integrity": 1,
    "log-analyzer": 1,
    "phishing-detector": 2,
    "vulnerability-assessment": 2
  },
  "sample_alerts": [
    {
      "rule_id": "BF-CREDENTIAL_B",
      "severity": "high",
      "status": "investigating",
      "source_ip": "203.0.113.55",
      "title": "6 failed logins from 203.0.113.55 within 300s window."
    },
    {
      "rule_id": "SIEM-004",
      "severity": "high",
      "status": "open",
      "title": "File integrity baseline drift detected"
    },
    {
      "rule_id": "SIEM-003",
      "severity": "high",
      "status": "open",
      "title": "Potential phishing campaign detected"
    }
  ]
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/siem/events`, `POST /events/batch`, `GET /events`, `GET /alerts`, `PATCH /alerts/{alert_id}`, `POST /alerts/{alert_id}/escalate`, `GET /rules`, `GET /metrics`
- **Technologies Used**: Python, FastAPI, SQLAlchemy 2, Recharts, React, TanStack Query.
- **Limitations**: Correlation runs synchronously on ingestion against relational tables (designed for lab/mid-scale workloads rather than multi-GB/s Kafka pipelines).
- **Security Considerations**: Requires `siem:read` for queries and `siem:write` for ingestion/triage/escalation (enforced server-side). Audit logs record alert escalations.

---

### Tool 07 — Brute-Force Detector

- **Tool Number**: `TOOL 07` · **Route**: `/tools/brute-force` · **Category**: Detection & Forensics
- **Purpose**: Perform defensive, sliding-window authentication log analysis to identify credential brute force, password spraying, and distributed targeting against accounts.
- **Security Problem Solved**: Raw failed-login counts hide attack patterns—this engine separates single-IP bursts, multi-account password spraying, and distributed targeting while allowing analysts to suppress trusted IPs and mark false positives.
- **Key Capabilities**: Syslog/SSH & JSONL authentication log parsing, configurable sliding window (`window_seconds`), IP threshold, spray-account threshold, account threshold, allowlist (`ignore_ips`), Recharts top offending IPs chart, automatic SIEM threat creation (`BF-*`), and one-click **Mark False Positive** disposition.
- **How It Works**: `brute_force.py` extracts `(timestamp, source_ip, username)` tuples from failed authentication entries, filters out `ignore_ips`, slides the configured time window, flags threshold breaches, persists `ScanSession`/`ScanResult` + `DetectedThreat` records, and links each alert to Mini SIEM.
- **Step-by-Step Usage**:
  1. Open **Brute-Force (`07`)**.
  2. Adjust window (`300s`), IP threshold (`5`), spray accounts (`4`), account threshold (`5`), and optional ignore IPs.
  3. Paste sanitised authentication logs (Syslog/SSH or JSONL).
  4. Click **Run Detection**.
  5. Review failures analysed, detections, source IPs, targeted accounts, offending-IP chart, and mark any benign burst as **False Positive**.
- **Input Requirements**: Non-empty authentication logs (up to 2 MB), `window_seconds` (`30–86400`), thresholds (`≥ 2`).
- **Processing Workflow**: Parse auth failures → suppress `ignore_ips` → sliding-window aggregation by IP and account → classify pattern → persist + emit SIEM alert.
- **Output Explanation**: KPI cards report total failures analysed, suppressed count, detections, unique source IPs, and targeted accounts, followed by a source-IP chart and actionable detections table.

```mermaid
flowchart TD
    A["Authentication Logs (Syslog / SSH / JSONL)"] --> B["Event Extraction & Allowlist Filter"]
    B --> C["Sliding-Window Attempt Aggregation"]
    C --> D["Threshold Evaluation (IP / Spray / Account)"]
    D --> E["Pattern Classification"]
    E --> F["SIEM Threat Alert & False-Positive Triage"]
```

<div align="center">
  <img src="documentation/assets/screenshots/brute-force-detector.png" alt="Tool 07 Brute-Force Detector flagging 6 failed logins from 203.0.113.55" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/brute-force-demo.mp4">brute-force-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (RFC 5737 <code>203.0.113.55</code> burst)</summary>

```json
{
  "label": "auth-log-analysis",
  "total_failures": 6,
  "detection_count": 1,
  "unique_source_ips": 1,
  "alert_emitted": {
    "rule_id": "BF-CREDENTIAL_B",
    "severity": "high",
    "source_ip": "203.0.113.55",
    "title": "6 failed logins from 203.0.113.55 within 300s window."
  }
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/brute-force/analyze`, `GET /history`, `PATCH /alerts/{threat_id}/false-positive`
- **Technologies Used**: Python `datetime`, `re`, `collections`, FastAPI, SQLAlchemy 2, Recharts, React.
- **Limitations**: Purely defensive log analysis—never executes active login attempts or password guessing against remote hosts.
- **Security Considerations**: False-positive considerations include NAT gateways, misconfigured monitoring agents, expired SSH keys, or scheduled CI runners—use `ignore_ips` and false-positive marking to tune noise. Requires `tools:use`.

---

### Tool 08 — Vulnerability Assessment

- **Tool Number**: `TOOL 08` · **Route**: `/tools/vulnerabilities` · **Category**: Recon & Assets
- **Purpose**: Match authorised asset/service/version inventories against known CVEs, classify severity with CVSS scores, distinguish confidence tiers, and provide remediation guidance.
- **Security Problem Solved**: Teams frequently confuse unverified banner guesses with confirmed vulnerable versions. CYBER//LAB explicitly tags every match as `confirmed`, `potential`, or `unverified` so remediation is prioritised accurately.
- **Key Capabilities**: Multi-row asset inventory builder (`asset`, `component`, `version`, `source`: `inventory` or `banner`), bundled offline 18-CVE catalog (`cve_catalog.json`), optional live NVD API v2.0 enrichment (`NVD_API_KEY`, graceful offline fallback), CVSS scores, confidence tiers, inline status management (`open`, `confirmed`, `remediated`, `accepted_risk`, `false_positive`), SIEM emission for high/critical findings, and JSON/CSV export.
- **How It Works**: `vuln_assessor.py` normalises component names and compares versions against `vuln_database.py` (and optionally `nvd_client.py`). Exact inventory version matches become `confirmed`, unversioned lookups become `potential`, and banner-derived heuristics become `unverified`.
- **Step-by-Step Usage**:
  1. Open **Vuln Assess (`08`)**.
  2. Set an assessment label (e.g., `asset-audit`) and add asset rows (`edge-gw-01`, `openssh`, `8.9p1`, `inventory`).
  3. Optionally toggle **Also query live NVD API v2.0**.
  4. Click **Run Assessment**.
  5. Review CVE IDs, CVSS scores, confidence tier badges, and click rows for remediation guidance; export as **JSON** or **CSV**.
- **Input Requirements**: 1–100 asset rows with `asset`, `component`, optional `version`, and `source` (`inventory` | `banner`).
- **Processing Workflow**: Authorised inventory → local CVE catalog (+ optional NVD v2.0) → version range matching → confidence tier & CVSS classification → persist `vulnerability_findings` → emit SIEM alert → report/export.
- **Output Explanation**: KPI row shows total, critical, confirmed, and inventory rows; findings table lists severity, CVE reference, CVSS score, asset/component/version, confidence badge, and triage status.

```mermaid
flowchart TD
    A["Authorised Asset Inventory"] --> B["Component & Version Normalisation"]
    B --> C["Local CVE Catalog (18 CVEs) + Optional NVD v2.0"]
    C --> D["Version Matching & Confidence Tiering"]
    D --> E["CVSS Severity Classification"]
    E --> F["Remediation Recommendations, JSON/CSV & SIEM"]
```

<div align="center">
  <img src="documentation/assets/screenshots/vulnerability-assessment.png" alt="Tool 08 Vulnerability Assessment matching OpenSSH 8.9p1 to CVEs" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/vulnerability-assessment-demo.mp4">vulnerability-assessment-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (<code>edge-gw-01</code> / <code>openssh 8.9p1</code>)</summary>

```json
[
  {
    "asset": "edge-gw-01",
    "component": "openssh",
    "detected_version": "8.9p1",
    "cve_id": "CVE-2023-38408",
    "title": "OpenSSH forwarded ssh-agent remote code execution",
    "severity": "critical",
    "cvss_score": 9.8,
    "confidence": "confirmed",
    "remediation": "Upgrade OpenSSH to 9.3p2+ and avoid forwarding ssh-agent to untrusted hosts."
  },
  {
    "asset": "edge-gw-01",
    "component": "openssh",
    "detected_version": "8.9p1",
    "cve_id": "CVE-2024-6387",
    "title": "OpenSSH regreSSHion unauthenticated remote code execution",
    "severity": "high",
    "cvss_score": 8.1,
    "confidence": "confirmed",
    "remediation": "Upgrade OpenSSH to 9.8p1 or later, or apply vendor backported security updates."
  }
]
```
</details>

- **API Endpoints**: `POST /api/v1/tools/vulnerabilities/assess`, `GET /findings`, `PATCH /findings/{finding_id}`, `GET /assessments/{scan_id}/export?format=json|csv`
- **Technologies Used**: Python, `httpx` (NVD v2.0 client), bundled `cve_catalog.json`, FastAPI, SQLAlchemy 2, React.
- **Limitations**: Local offline catalog contains 18 curated high-profile CVEs for deterministic offline operation; broader CVE coverage requires live NVD API v2.0 access. Does not account for OS vendor backport patches automatically—always verify `confidence` and distro advisories.
- **Security Considerations**: Clearly separates `confirmed`, `potential`, and `unverified` findings. Optional `NVD_API_KEY` is read strictly from environment variables and never logged. Requires `tools:use`.

---

### Tool 09 — Python Port Scanner

- **Tool Number**: `TOOL 09` · **Route**: `/tools/port-scanner` · **Category**: Recon & Assets
- **Purpose**: Provide a distinct, highly configurable Python asyncio TCP port-scanning engine focused on granular port-level tuning, bounded concurrency, rate pacing, safe banner grabs, progress tracking, and job cancellation.
- **How It Differs from Tool 01 (Network Scanner)**: Tool 01 targets multi-host CIDR discovery and delegates to the Rust `network-engine` worker for high-throughput host/port sweeps. Tool 09 focuses on **single authorised hosts** with fine-grained Python asyncio job controls: concurrency (`1–100`), per-probe timeout (`100–3000 ms`), inter-probe rate delay (`0–500 ms`), optional safe banner capture, cancellation endpoint, and port-level latency telemetry.
- **Key Capabilities**: Single-host validation against `ALLOWED_SCAN_CIDRS`, port ranges up to 2,048 ports, bounded semaphore concurrency, rate pacing, safe banner read, progress percentage (`0–100%`), active job cancellation (`POST /jobs/{id}/cancel`), persistent job history, and JSON/CSV export.
- **Step-by-Step Usage**:
  1. Open **Port Scanner (`09`)**.
  2. Enter an authorised host IP (e.g., `127.0.0.1`).
  3. Tune concurrency (`1–100`), timeout (`100–3000 ms`), rate delay (`0–500 ms`), and TCP port range (max 2,048).
  4. Toggle safe banner capture if desired and check **I confirm explicit authorisation to scan this host**.
  5. Click **Execute Port Scan** and inspect progress, open/closed counts, latency per port, and banners.
  6. Export results as **JSON** or **CSV**.
- **Input Requirements**: Single authorised IP (`max_hosts=1`), `authorization_confirmed: true`, `ports` (`≤ 2048` ports), bounded concurrency/timeout/rate delay.
- **Processing Workflow**: Validate single host via `target_policy.py` → parse port list → execute `PortScanJobManager` bounded asyncio tasks → collect state/service/latency/banner → persist job & results → export.
- **Output Explanation**: KPI row shows completion progress (`100%`, `3/3 ports`), open/closed counts, and duration (`ms`); detail table lists port/protocol, state, inferred service, optional banner, and per-port latency.

```mermaid
flowchart TD
    A["Single Host + Tuning Config"] --> B["Policy Validation (max_hosts=1)"]
    B --> C["Port Range Parser (max 2048)"]
    C --> D["Bounded Asyncio PortScanJobManager"]
    D --> E["State, Service, Latency & Safe Banner"]
    E --> F["DB Persistence & JSON / CSV Export"]
```

<div align="center">
  <img src="documentation/assets/screenshots/port-scanner.png" alt="Tool 09 Python Port Scanner completing 3/3 ports on 127.0.0.1" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/port-scanner-demo.mp4">port-scanner-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (<code>POST /api/v1/tools/port-scanner/jobs</code> on <code>127.0.0.1</code>)</summary>

```json
{
  "target": "127.0.0.1",
  "status": "completed",
  "total_ports": 3,
  "completed_ports": 3,
  "progress_pct": 100.0,
  "open_count": 3,
  "closed_count": 0,
  "filtered_count": 0,
  "concurrency": 50,
  "timeout_ms": 500,
  "rate_delay_ms": 0,
  "grab_banner": true,
  "duration_ms": 324.82
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/port-scanner/jobs`, `GET /jobs`, `GET /jobs/{job_id}`, `POST /jobs/{job_id}/cancel`, `GET /jobs/{job_id}/export?format=json|csv`
- **Technologies Used**: Python `asyncio`, `asyncio.Semaphore`, FastAPI, SQLAlchemy 2, React.
- **Limitations**: Single-host scope (`max_hosts=1`), TCP only, max 2,048 ports per job. Banner capture performs only minimal non-intrusive reads.
- **Security Considerations**: Same strict `ALLOWED_SCAN_CIDRS`, explicit authorisation checkbox, and cloud-metadata blocklist as Tool 01. Requires `scans:execute`.

---

### Tool 10 — Incident Response

- **Tool Number**: `TOOL 10` · **Route**: `/tools/incidents` · **Category**: Operations
- **Purpose**: Manage security incidents from detection through containment, remediation, resolution, and post-incident reporting—connecting alerts from Mini SIEM directly into tracked investigations.
- **Security Problem Solved**: Ad-hoc chat messages and disconnected notes break chain-of-custody during active incidents. CYBER//LAB enforces sequential incident IDs (`INC-YYYY-NNNN`), SHA-256-verified evidence attachments, structured checklists, and chronological audit timelines.
- **Key Capabilities**: Manual creation or one-click escalation from Mini SIEM, severity/status lifecycle (`open`, `investigating`, `contained`, `remediated`, `resolved`, `closed`), interactive **Containment** and **Remediation** checklists, **Evidence Locker** with automatic SHA-256 digest computation and copy buttons, timestamped **Investigation Timeline** notes, and **Markdown / JSON** incident report export.
- **How It Works**: Stores incidents in `incidents` and evidence in `incident_evidence` (`CASCADE` delete). Escalated SIEM alerts preserve their full rule ID, indicators, and source IP as an immutable SHA-256-hashed `SIEM_ALERT` evidence entry and record who escalated and when on the timeline.
- **Step-by-Step Usage**:
  1. Escalate an alert from **Mini SIEM (`06`)** or open **Incidents (`10`)** and click **New Incident**.
  2. Select the incident (e.g., `INC-2026-0001`) from the left list.
  3. Toggle items in the **Containment Checklist** and **Remediation Checklist**.
  4. Attach log excerpts, IOCs, or JSON findings via the **Evidence Locker** (SHA-256 hash computed server-side).
  5. Record progress notes in the **Investigation Timeline**.
  6. Update incident status as investigation advances and export the report as **MD** or **JSON**.
- **Input Requirements**: Incident title, severity, category, description; evidence title, type, and content; investigation note text.
- **Processing Workflow**: SIEM alert / manual trigger → create `INC-YYYY-NNNN` → attach SHA-256 evidence → track checklists & notes → resolve → export MD/JSON report (also archived in `reports`).
- **Output Explanation**: Split workspace shows the incident queue on the left and full case detail on the right: header/status/export buttons, dual checklists, SHA-256 Evidence Locker, and chronological timeline.

```mermaid
flowchart TD
    A["SIEM Alert Escalation / Manual Creation"] --> B["Incident Record (INC-YYYY-NNNN)"]
    B --> C["Evidence Locker (Auto SHA-256)"]
    B --> D["Investigation Timeline & Notes"]
    B --> E["Containment Checklist"]
    E --> F["Remediation Checklist"]
    F --> G["Resolution & MD / JSON Report"]
```

<div align="center">
  <img src="documentation/assets/screenshots/incident-response.png" alt="Tool 10 Incident Response displaying escalated INC-2026-0001 with SHA-256 evidence" width="100%" />
  <br/>
  <sub><b>Live Demonstration:</b> <a href="documentation/assets/demonstrations/incident-response-demo.mp4">incident-response-demo.mp4</a></sub>
</div>

<details>
<summary><b>Verified Example Output</b> (<code>INC-2026-0001</code> escalated from Mini SIEM)</summary>

```json
{
  "incident_key": "INC-2026-0001",
  "title": "[BF-CREDENTIAL_B] 6 failed logins from 203.0.113.55 within 300s window.",
  "severity": "high",
  "status": "open",
  "category": "brute-force",
  "timeline": [
    {
      "actor": "demo_ops",
      "action": "escalated",
      "detail": "Escalated from SIEM alert BF-CREDENTIAL_B (af16910a-14fb-4817-92b0-d51b94dcbf4a)"
    },
    {
      "actor": "demo_ops",
      "action": "note",
      "detail": "Confirmed policy drift on lab baseline; containment initiated."
    }
  ]
}
```
</details>

- **API Endpoints**: `POST /api/v1/tools/incidents`, `GET /`, `GET /{incident_id}`, `PATCH /{incident_id}`, `POST /{incident_id}/evidence`, `POST /{incident_id}/notes`, `GET /{incident_id}/report?format=json|markdown`
- **Technologies Used**: Python `hashlib` (SHA-256), FastAPI, SQLAlchemy 2, React, TanStack Query.
- **Limitations**: Evidence attachments are text/JSON payloads stored in PostgreSQL rather than external object storage (S3/MinIO) for large binary disk images.
- **Security Considerations**: Requires `incidents:read` to inspect and `incidents:write` to modify cases or attach evidence; report exports require `reports:export`.

---

## System Architecture

Vector SVG diagrams in the CYBER//LAB dark theme are committed under `documentation/assets/diagrams/`:

- [system-architecture.svg](documentation/assets/diagrams/system-architecture.svg) — Container-native multi-engine topology
- [frontend-architecture.svg](documentation/assets/diagrams/frontend-architecture.svg) — React 18 code-split feature modules & chunks
- [backend-architecture.svg](documentation/assets/diagrams/backend-architecture.svg) — FastAPI middleware, routers, engines & Rust worker
- [database-architecture.svg](documentation/assets/diagrams/database-architecture.svg) — 15-table PostgreSQL 16 schema groups

### 1. Overall System Architecture

```mermaid
flowchart TB
    Browser["Browser (React 18 + TypeScript Strict + Vite 6)"]
    Nginx["Nginx Reverse Proxy Container (:80 / :8080)"]
    API["Python 3.12 FastAPI API (:8000)"]
    DB[("PostgreSQL 16 / SQLite Dev (15 Tables)")]
    Rust["Rust Worker: network-engine + shared-core (:8090 internal)"]
    NVD["Optional NVD API v2.0 (Fallback: Local Catalog)"]

    Browser -->|"HTTPS / HTTP"| Nginx
    Nginx -->|"Static SPA Bundle"| Browser
    Nginx -->|"/api/v1/*"| API
    API -->|"SQLAlchemy 2 + Alembic"| DB
    API -->|"X-Internal-Token"| Rust
    API -.->|"Optional CVE Lookup"| NVD
```

### 2. Frontend Architecture

```mermaid
flowchart LR
    Main["main.tsx + QueryClient"] --> Router["router.tsx (React.lazy)"]
    Router --> Guard["ProtectedRoute (JWT Session)"]
    Guard --> Shell["AppShell (Rail, Ctrl+K, ?, Chords)"]
    Shell --> Boundary["ErrorBoundary + Suspense"]
    Boundary --> Pages["Dashboard + 10 Tools + Reports + Settings"]
    Pages --> UI["14 UI Primitives (src/components/ui/)"]
    Pages --> Stores["Zustand (authStore, toastStore)"]
    Pages --> Client["src/lib/api.ts (Auto Token Refresh)"]
```

### 3. Backend Architecture

```mermaid
flowchart LR
    Req["HTTP Request"] --> MW["Middleware (X-Request-ID, CSP, no-store, 413 Guard)"]
    MW --> Auth["JWT Auth + RBAC Dependency"]
    Auth --> Routers["15 Routers (api/v1/*)"]
    Routers --> Engines["12 Engines (app/engines/*)"]
    Engines --> Repos["5 Repositories (app/repositories/*)"]
    Engines --> RustCli["integrations/rust_client.py"]
    Engines --> NvdCli["integrations/nvd_client.py"]
    Repos --> ORM["SQLAlchemy 2 ORM"]
```

### 4. Database Layer Architecture

```mermaid
flowchart TB
    Alembic["Alembic (0001_initial_schema.py)"] --> Engine["SQLAlchemy 2 Engine (session.py)"]
    Engine --> PG["PostgreSQL 16 (UUID, JSONB, TIMESTAMPTZ)"]
    Engine --> SQLite["SQLite (Local Dev & Tests)"]
    ORM["Portable Types (UUIDType, JSONBCompat)"] --> Engine
```

### 5. Security Event Pipeline

```mermaid
flowchart LR
    T3["Tool 03 Phishing"] --> Bus["ingest_and_correlate()"]
    T4["Tool 04 Logs"] --> Bus
    T5["Tool 05 Integrity"] --> Bus
    T7["Tool 07 Brute-Force"] --> Bus
    T8["Tool 08 Vuln Assess"] --> Bus
    Manual["SIEM API / UI"] --> Bus
    Bus --> SE[("security_events")]
    SE --> Rules["Correlation Rules (SIEM-001..005)"]
    Rules --> DT[("detected_threats")]
    DT --> Esc["POST /siem/alerts/{id}/escalate"]
    Esc --> INC[("incidents + incident_evidence")]
```

### 6. Cross-Tool Integration

```mermaid
flowchart TB
    Tools["All 10 Security Tools"] --> Findings["GET /api/v1/platform/findings"]
    Tools --> Activity["GET /api/v1/platform/activity"]
    Findings --> ReportsUI["Reports & Analytics (/reports)"]
    Activity --> Dash["Security Dashboard (/)"]
    ReportsUI --> RepGen["report_generator.py (PDF 1.4 / JSON / CSV / MD)"]
    RepGen --> ReportsDB[("reports Table")]
```

---

## Technology Stack

Every entry below reflects an actual dependency present in `frontend/package.json`, `backend/python/requirements.txt`, `backend/rust/Cargo.toml`, or container configuration files.

### Frontend (`frontend/`)
| Technology | Version | Role |
| --- | --- | --- |
| React | `18.3.1` | Component-driven UI runtime |
| TypeScript | `5.7.3` | Strict static typing across all workspaces |
| Vite | `6.0.11` | Dev server, `/api` proxy, and Rollup production bundling (`manualChunks`) |
| Tailwind CSS | `3.4.17` | Utility styling using exact CYBER//LAB design tokens |
| React Router | `7.1.5` | Client routing with `React.lazy()` code splitting |
| TanStack Query | `5.66.0` | Server-state caching, polling, and mutation invalidation |
| Zustand | `5.0.3` | Lightweight auth session and toast notification stores |
| Zod | `3.24.2` | Frontend schema validation (auth & forms) |
| Recharts | `2.15.1` | Live bar/timeline analytics visualisations |
| Lucide React | `0.475.0` | Consistent icon set |
| Vitest + Testing Library | `3.0.4` / `16.2.0` | Component and workflow tests (`jsdom`) |
| ESLint + Prettier | `9.19.0` / `3.4.2` | Static linting and code formatting |

### Python Backend (`backend/python/`)
| Technology | Version | Role |
| --- | --- | --- |
| Python | `3.12+` | Runtime for REST API and analytical security engines |
| FastAPI + Uvicorn | `0.115.8` / `0.34.0` | Async REST API framework and ASGI server |
| Pydantic + pydantic-settings | `2.10.6` / `2.7.1` | Request/response DTO validation and typed env config |
| SQLAlchemy | `2.0.38` | Parameterized ORM and portable PostgreSQL/SQLite models |
| Alembic | `1.14.1` | Database schema migration management |
| psycopg (binary) | `3.2.5` | PostgreSQL 16 database driver |
| PyJWT + argon2-cffi | `2.10.1` / `23.1.0` | JWT token issuance/verification and Argon2id password hashing |
| email-validator | `2.2.0` | RFC email validation via Pydantic `EmailStr` |
| httpx + python-multipart | `0.28.1` / `0.0.20` | Async Rust/NVD client and streaming file uploads |
| Pytest + pytest-asyncio + Ruff | `8.3.4` / `0.25.3` / `0.9.6` | Automated unit/API/E2E tests and linting |

### Rust Worker (`backend/rust/`)
| Crate | Role |
| --- | --- |
| `tokio` (`1.43`) | Async runtime for bounded-concurrency network tasks |
| `axum` (`0.8`) + `tower` (`0.5`) | Internal HTTP worker service (`/health`, `/internal/scan/tcp`, `/internal/integrity/hash`) |
| `serde` / `serde_json` (`1.0`) | Typed JSON serialization |
| `ipnet` (`2.11`) | Target IP/CIDR allowlist and prefix enforcement |
| `sha2` (`0.10`) + `hex` (`0.4`) | Streaming 64 KB SHA-256 hashing |
| `thiserror` (`2.0`) | Structured domain errors |
| `tracing` / `tracing-subscriber` (`0.1`/`0.3`) | Structured JSON logging |

### Infrastructure
- **Docker & Docker Compose** (`docker-compose.yml`, `docker-compose.prod.yml`, `Dockerfile`, `infrastructure/Dockerfile.frontend`, `infrastructure/Dockerfile.rust`)
- **Nginx** (`infrastructure/nginx.conf`) — static SPA delivery + `/api/` reverse proxy
- **GitHub Actions** (`.github/workflows/ci.yml`) — frontend, Python + Alembic round-trip, and Rust CI pipelines

---

## Project Directory Structure

```text
CYBER-LAB/
├── .github/workflows/ci.yml          # CI pipeline (Frontend, Python/Alembic, Rust)
├── .env.example                      # Documented environment variable template
├── alembic.ini                       # Alembic configuration (points to migrations/)
├── Dockerfile                        # Production Python FastAPI container image
├── docker-compose.yml                # Local multi-container stack
├── docker-compose.prod.yml           # Hardened production stack (no default secrets)
├── ARCHITECTURE.md                   # System design & service boundaries
├── CHANGELOG.md                      # Release notes (v1.0.0)
├── COMMIT_PLAN.md                    # 50 sequential commit tracker
├── DEVELOPMENT_ROADMAP.md            # 20 milestone acceptance tracker
├── PROJECT_STATUS.md                 # Engineering release status
├── SECURITY.md                       # Threat boundaries & disclosure policy
├── backend/
│   ├── python/
│   │   ├── main.py                   # Uvicorn entrypoint (main:app)
│   │   ├── pyproject.toml            # Ruff & Pytest config (v1.0.0)
│   │   ├── requirements.txt          # Pinned Python dependencies
│   │   ├── app/
│   │   │   ├── api/v1/               # 15 versioned REST routers
│   │   │   ├── core/                 # Config, security, RBAC, rate limit, logging, errors
│   │   │   ├── database/             # Engine, session, base types, idempotent seed
│   │   │   ├── engines/              # 12 security/report engines + offline datasets
│   │   │   │   └── data/             # common_passwords.txt, cve_catalog.json
│   │   │   ├── integrations/         # rust_client.py, nvd_client.py
│   │   │   ├── models/               # 15 SQLAlchemy 2 ORM models
│   │   │   ├── repositories/         # 5 database repository modules
│   │   │   ├── schemas/              # Pydantic v2 DTOs
│   │   │   └── services/             # auth, audit, dashboard, severity services
│   │   └── tests/                    # 50 passing unit, API, security & E2E tests
│   └── rust/
│       ├── Cargo.toml                # Cargo workspace (v1.0.0, LTO release profile)
│       ├── Cargo.lock
│       └── crates/
│           ├── shared-core/          # CIDR policy, metadata blocklist, SHA-256
│           └── network-engine/       # Axum HTTP worker (/internal/scan/tcp, /integrity/hash)
├── documentation/
│   ├── API_REFERENCE.md              # Full endpoint reference
│   ├── DEPLOYMENT.md                 # Container-native production deployment guide
│   ├── TOOLS_GUIDE.md                # Operator guide for all 10 tools
│   └── assets/
│       ├── branding/                 # cyber-lab-banner.png
│       ├── screenshots/              # 12 real captured UI screenshots
│       ├── demonstrations/           # Overview GIF + 11 real MP4 demos
│       └── diagrams/                 # 4 dark-mode architecture SVG diagrams
├── frontend/
│   ├── package.json                  # v1.0.0 scripts & dependencies
│   ├── vite.config.ts                # /api proxy, Vitest config, manualChunks
│   ├── tailwind.config.ts            # CYBER//LAB design tokens
│   └── src/
│       ├── app/router.tsx            # Lazy-loaded route table
│       ├── components/               # CommandPalette, ErrorBoundary, Shortcuts, ui/ (14 primitives)
│       ├── features/                 # Dashboard + 10 tool workspaces + colocated tests
│       ├── layouts/AppShell.tsx      # Collapsible rail, header, keyboard chords
│       ├── lib/                      # api.ts, cn.ts, tools.ts
│       ├── pages/                    # Login, Register, ReportsAnalytics, Settings
│       ├── stores/                   # authStore.ts, toastStore.ts
│       └── test/setup.ts             # Testing Library + ResizeObserver setup
├── infrastructure/
│   ├── Dockerfile.frontend           # Multi-stage Vite build → Nginx
│   ├── Dockerfile.rust               # Multi-stage Rust builder → Debian slim
│   └── nginx.conf                    # SPA fallback + /api/ proxy
├── migrations/
│   ├── env.py                        # Alembic runtime environment
│   └── versions/0001_initial_schema.py
└── scripts/
    ├── dev.ps1                       # Starts Rust, FastAPI, and Vite locally
    └── test-all.ps1                  # Runs Frontend + Python + Rust checks
```

---

## Installation and Local Setup

### Prerequisites
- **Git**
- **Node.js 22+** (tested locally on Node 24) & `npm`
- **Python 3.12+**
- **Rust toolchain** (stable `rustc` & `cargo`) — optional for API-only testing (Python fallbacks activate automatically), recommended for full Tool 01/05 performance
- **Docker & Docker Compose** (for PostgreSQL 16 and containerized stack; optional if using SQLite locally)

### 1. Clone the Repository

```bash
git clone https://github.com/DDharm007/CYBER-LAB.git
cd CYBER-LAB
```

### 2. Configure Environment

```powershell
# PowerShell (Windows)
Copy-Item .env.example .env
```

```bash
# macOS / Linux
cp .env.example .env
```

### 3. Option A — Run Full Stack with Docker Compose

```bash
docker compose up --build
```

Services start on:
- Frontend (Nginx): `http://localhost:8080`
- FastAPI Backend: `http://localhost:8000` (OpenAPI docs: `http://localhost:8000/api/docs`)
- PostgreSQL 16: `localhost:5432` (persistent volume `cyberlab_pgdata`)
- Rust Worker: internal Docker network (`http://rust-engine:8090`)

### 4. Option B — Run Locally Without Docker (Manual or `scripts\dev.ps1`)

**Start PostgreSQL (optional — omit to use local SQLite `cyberlab_dev.db`):**
```bash
docker compose up -d postgres
```

**Python API (`backend/python`):**
```powershell
# Windows PowerShell
cd backend\python
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run Alembic migrations from repo root
cd ..\..
.\backend\python\.venv\Scripts\alembic.exe upgrade head

# Start FastAPI
cd backend\python
.\.venv\Scripts\uvicorn.exe main:app --host 127.0.0.1 --port 8000 --reload
```

```bash
# macOS / Linux
cd backend/python
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd ../.. && alembic upgrade head
cd backend/python && uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

**Rust Worker (`backend/rust`):**
```bash
cd backend/rust
cargo build --workspace
cargo run -p network-engine
```

**Frontend (`frontend`):**
```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api/*` directly to `http://127.0.0.1:8000`.

> On Windows PowerShell, `.\scripts\dev.ps1` launches all three local services in separate windows in one command.

---

## Environment Configuration

All settings are defined in `backend/python/app/core/config.py` and templated in `.env.example`. Never commit `.env` or real secrets.

| Variable | Example / Default | Purpose |
| --- | --- | --- |
| `APP_ENV` | `development` | `development`, `testing`, or `production` (production enforces strong JWT secret) |
| `APP_NAME` | `CYBER//LAB` | API title metadata |
| `APP_VERSION` | `1.0.0` | Reported API version |
| `LOG_LEVEL` | `INFO` | Structured JSON log level |
| `DATABASE_URL` | `postgresql+psycopg://...` or `sqlite:///./cyberlab_dev.db` | SQLAlchemy 2 database URL |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | `cyberlab` | Used by Docker Compose PostgreSQL service |
| `JWT_SECRET_KEY` | *(required ≥ 32 chars in prod)* | HS256 JWT signing key |
| `JWT_ALGORITHM` | `HS256` | JWT signing algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Access token lifetime (`5–1440`) |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token session lifetime (`1–90`) |
| `RUST_ENGINE_URL` | `http://127.0.0.1:8090` | Internal URL for Rust worker probes & RPC |
| `RUST_ENGINE_BIND` | `127.0.0.1:8090` | Bind address for Rust `network-engine` |
| `RUST_INTERNAL_TOKEN` | *(shared secret)* | Required `X-Internal-Token` header for Rust RPC |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080` | Allowed frontend origins |
| `ALLOWED_SCAN_CIDRS` | `127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | Authorised target allowlist for Tools 01 & 09 |
| `FIM_ALLOWED_ROOTS` | *(empty locally; recommended in prod)* | Optional allowed root directories for Tool 05 |
| `MAX_UPLOAD_BYTES` | `10485760` | Maximum request/upload body size (10 MB) |
| `RATE_LIMIT_AUTH_PER_MIN` | `20` | Sliding-window auth endpoint rate limit |
| `NVD_API_KEY` | *(optional)* | Enables authenticated live NVD API v2.0 queries |
| `VITE_API_BASE_URL` | `/api/v1` | Frontend API base path |

Generate strong local/production secrets with:
```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## API Documentation

Interactive OpenAPI documentation is available locally whenever `APP_ENV != production` at **`http://127.0.0.1:8000/api/docs`**. Full endpoint documentation lives in [documentation/API_REFERENCE.md](./documentation/API_REFERENCE.md).

### Unified Error Envelope

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": [{ "loc": ["body", "email"], "msg": "value is not a valid email address", "type": "value_error" }],
    "request_id": "uuid"
  }
}
```

### Route Summary (Base Prefix: `/api/v1`)

| Domain | Endpoints | Auth / Permission |
| --- | --- | --- |
| **Health** | `GET /health`, `GET /ready` | Public |
| **Auth** | `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}` | Public / Bearer (`no-store`) |
| **Admin** | `GET /admin/users`, `PATCH /admin/users/{id}/role`, `GET /admin/audit-logs` | `users:manage`, `audit:read` |
| **Dashboard** | `GET /dashboard/overview`, `GET /dashboard/analytics`, `GET /dashboard/tool-status` | `dashboard:read` |
| **Platform & Reports** | `GET /platform/findings`, `GET /platform/activity`, `POST /reports/generate`, `GET /reports`, `GET /reports/{id}/download?format=pdf\|json\|csv\|markdown` | `dashboard:read`, `reports:read`, `reports:export` |
| **Tool 01 — Network Scanner** | `POST /tools/network-scanner/validate`, `POST /scan`, `GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/export` | `scans:execute` / `scans:read` |
| **Tool 02 — Password Analyzer** | `POST /tools/password-analyzer/analyze`, `POST /generate` | `tools:use` (`no-store`) |
| **Tool 03 — Phishing Detector** | `POST /tools/phishing-detector/analyze-url`, `POST /analyze-email`, `GET /history` | `tools:use` / `scans:read` |
| **Tool 04 — Log Analyzer** | `POST /tools/log-analyzer/analyze`, `GET /history`, `GET /analyses/{id}`, `GET /analyses/{id}/export` | `tools:use` / `scans:read` |
| **Tool 05 — File Integrity** | `POST /tools/file-integrity/baselines`, `GET /baselines`, `POST /baselines/{name}/verify`, `GET /baselines/{name}/history`, `DELETE /baselines/{name}` | `tools:use` / `scans:read` |
| **Tool 06 — Mini SIEM** | `POST /tools/siem/events`, `POST /events/batch`, `GET /events`, `GET /alerts`, `PATCH /alerts/{id}`, `POST /alerts/{id}/escalate`, `GET /rules`, `GET /metrics` | `siem:read` / `siem:write` |
| **Tool 07 — Brute-Force** | `POST /tools/brute-force/analyze`, `GET /history`, `PATCH /alerts/{threat_id}/false-positive` | `tools:use` / `siem:write` |
| **Tool 08 — Vuln Assessment** | `POST /tools/vulnerabilities/assess`, `GET /findings`, `PATCH /findings/{id}`, `GET /assessments/{scan_id}/export` | `tools:use` / `scans:read` |
| **Tool 09 — Port Scanner** | `POST /tools/port-scanner/jobs`, `GET /jobs`, `GET /jobs/{id}`, `POST /jobs/{id}/cancel`, `GET /jobs/{id}/export` | `scans:execute` / `scans:read` |
| **Tool 10 — Incident Response** | `POST /tools/incidents`, `GET /`, `GET /{id}`, `PATCH /{id}`, `POST /{id}/evidence`, `POST /{id}/notes`, `GET /{id}/report` | `incidents:read` / `incidents:write` / `reports:export` |

---

## Database Architecture

CYBER//LAB persists state across **15 relational tables** managed by SQLAlchemy 2 and Alembic (`migrations/versions/0001_initial_schema.py`). Portable column wrappers (`UUIDType`, `JSONBCompat`) emit native PostgreSQL `UUID`, `JSONB`, and `TIMESTAMPTZ` DDL in production while supporting SQLite cleanly during local testing.

```mermaid
erDiagram
    ROLES ||--o{ USERS : assigns
    USERS ||--o{ USER_SESSIONS : owns
    USERS ||--o{ AUDIT_LOGS : generates
    USERS ||--o{ SCAN_SESSIONS : runs
    USERS ||--o{ INTEGRITY_RECORDS : records
    USERS ||--o{ INCIDENTS : owns
    USERS ||--o{ INCIDENT_EVIDENCE : attaches
    USERS ||--o{ REPORTS : generates

    SCAN_SESSIONS ||--o{ SCAN_TARGETS : targets
    SCAN_SESSIONS ||--o{ SCAN_RESULTS : produces
    SCAN_SESSIONS ||--o{ VULNERABILITY_FINDINGS : links

    SECURITY_EVENTS ||--o{ DETECTED_THREATS : triggers
    INCIDENTS ||--o{ INCIDENT_EVIDENCE : contains

    ROLES {
        uuid id PK
        string name UK
        jsonb permissions
    }
    USERS {
        uuid id PK
        string email UK
        string username UK
        string password_hash
        uuid role_id FK
        bool is_active
    }
    USER_SESSIONS {
        uuid id PK
        uuid user_id FK
        string refresh_jti UK
        datetime expires_at
        datetime revoked_at
    }
    AUDIT_LOGS {
        uuid id PK
        uuid user_id FK
        string action
        string status
        jsonb details
    }
    SCAN_SESSIONS {
        uuid id PK
        string tool_name
        string status
        bool authorization_confirmed
        jsonb config
        jsonb summary
    }
    SCAN_TARGETS {
        uuid id PK
        uuid scan_session_id FK
        string target
        string target_type
    }
    SCAN_RESULTS {
        uuid id PK
        uuid scan_session_id FK
        string host
        int port
        string state
        string severity
    }
    SECURITY_EVENTS {
        uuid id PK
        string source_tool
        string event_type
        string severity
        string source_ip
        datetime occurred_at
    }
    DETECTED_THREATS {
        uuid id PK
        uuid source_event_id FK
        string rule_id
        string severity
        string status
        string source_ip
    }
    VULNERABILITY_FINDINGS {
        uuid id PK
        uuid scan_session_id FK
        string asset
        string component
        string cve_id
        float cvss_score
        string confidence
    }
    INTEGRITY_RECORDS {
        uuid id PK
        string baseline_name
        string file_path
        string sha256_hash
        string change_status
    }
    INCIDENTS {
        uuid id PK
        string incident_key UK
        string severity
        string status
        jsonb containment_checklist
        jsonb remediation_checklist
        jsonb timeline
    }
    INCIDENT_EVIDENCE {
        uuid id PK
        uuid incident_id FK
        string evidence_type
        string sha256_hash
    }
    REPORTS {
        uuid id PK
        string title
        string report_type
        string format
        jsonb payload
    }
    TOOL_SETTINGS {
        uuid id PK
        string tool_id UK
        bool enabled
        jsonb config
    }
```

Key composite indexes protect query latency on high-growth tables: `ix_audit_logs_action_created`, `ix_scan_sessions_tool_status`, `ix_scan_results_session_severity`, `ix_security_events_source_occurred`, `ix_security_events_severity_occurred`, `ix_detected_threats_severity_status`, `ix_vuln_findings_cve_asset`, `ix_vuln_findings_severity_status`, `ix_integrity_baseline_path`, `ix_integrity_status_checked`, and `ix_incidents_severity_status`.

---

## Testing and Quality Assurance

Run the full verification suite across all three stacks in one command on Windows:

```powershell
.\scripts\test-all.ps1
```

Or run each stack individually:

```bash
# Frontend
cd frontend
npm run typecheck && npm run lint && npm run test -- --run && npm run build

# Python API + Alembic round-trip
ruff check backend/python migrations
alembic upgrade head && alembic downgrade base && alembic upgrade head
cd backend/python && pytest

# Rust workspace
cd backend/rust
cargo fmt --all -- --check && cargo test --workspace
```

### Verified `v1.0.0` Test Results

| Suite | Checks Run | Result |
| --- | --- | --- |
| **Frontend (`cyber-lab-frontend@1.0.0`)** | `tsc --noEmit`, `eslint .`, `vitest --run`, `vite build` | **17 test files / 25 tests passed**; build clean (`index` 86.78 kB, `query-vendor` 104.03 kB, `react-vendor` 229.26 kB, `recharts-vendor` 395.90 kB) |
| **Python API (`cyber-lab-api@1.0.0`)** | `ruff check backend/python migrations`, Alembic `upgrade -> downgrade -> upgrade`, `pytest` | **50 / 50 passed** (including auth, RBAC, SQLi/SSRF/traversal boundaries, security hardening, cross-tool pipeline, PDF/JSON/CSV/MD reports, and full 10-tool E2E) |
| **Rust Workspace (`v1.0.0`)** | `cargo fmt --all -- --check`, `cargo test --workspace` | **10 / 10 passed** (0 warnings: 6 `shared-core`, 4 `network-engine`) |

---

## Security Model

CYBER//LAB is built strictly for **defensive security analysis and explicitly authorised testing** (see [SECURITY.md](./SECURITY.md)):

- **Authorised Target Enforcement**: Tools 01 and 09 require `authorization_confirmed = true`, validate against `ALLOWED_SCAN_CIDRS`, cap CIDR expansion at `/24`, and block cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) in both Python and Rust.
- **Authentication & RBAC**: Argon2id password hashing, HS256 JWT access tokens (30 min) with rotating revocable refresh sessions (7 days), server-side `admin` / `analyst` / `viewer` permission dependencies on every protected route, and production startup failure if `JWT_SECRET_KEY` is missing or weak (< 32 chars).
- **Rate Limiting & HTTP Hardening**: Sliding-window rate limiting on auth routes; `Content-Security-Policy`, `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on `/api/v1/auth/*` and `/api/v1/tools/password-analyzer/*`, and `Content-Length` `413`/`400` payload guard.
- **SSRF & Rendering Safety**: Phishing Detector validates URL schemes, blocks non-public IPs during redirect tracing, and renders extracted URLs non-clickable.
- **Upload & Path Hygiene**: Streaming upload parsing bounded by `MAX_UPLOAD_BYTES` (default 10 MB); File Integrity Monitor skips symlinks, blocks `..` traversal, and honours `FIM_ALLOWED_ROOTS`.
- **Secret Hygiene**: Password Analyzer never persists or logs submitted passwords; structured JSON logs redact sensitive keys (`password`, `token`, `authorization`, `secret`, `api_key`, `cookie`); SQLAlchemy parameterized queries prevent SQL injection.
- **Container Isolation**: `docker-compose.prod.yml` isolates PostgreSQL and Rust `network-engine` on an `internal: true` bridge network with `no-new-privileges:true`, read-only root filesystem on Rust, CPU/memory limits, and zero default passwords.

---

## Development Roadmap

All **20 milestones** are complete (`DEVELOPMENT_ROADMAP.md`):

| # | Milestone | Commits | Status |
| --- | --- | --- | --- |
| 01 | Architecture and Repository Foundation | 01–03 | `DONE` |
| 02 | Design System and Application Shell | 04–05 | `DONE` |
| 03 | Authentication and User Management | 06–07 | `DONE` |
| 04 | PostgreSQL and Data Layer | 08–09 | `DONE` |
| 05 | Security Dashboard | 10–11 | `DONE` |
| 06 | Network Scanner (Tool 01) | 12–14 | `DONE` |
| 07 | Password Analyzer (Tool 02) | 15–16 | `DONE` |
| 08 | Phishing Detector (Tool 03) | 17–19 | `DONE` |
| 09 | Log Analyzer (Tool 04) | 20–21 | `DONE` |
| 10 | File Integrity Monitor (Tool 05) | 22–23 | `DONE` |
| 11 | Mini SIEM (Tool 06) | 24–26 | `DONE` |
| 12 | Brute-Force Detector (Tool 07) | 27–28 | `DONE` |
| 13 | Vulnerability Assessment (Tool 08) | 29–31 | `DONE` |
| 14 | Advanced Port Scanner (Tool 09) | 32–33 | `DONE` |
| 15 | Incident Response (Tool 10) | 34–36 | `DONE` |
| 16 | Cross-Tool Integration | 37–39 | `DONE` |
| 17 | Reporting and Data Visualisation | 40–41 | `DONE` |
| 18 | Advanced UI Polish and Accessibility | 42–43 | `DONE` |
| 19 | Security, Performance and Quality Assurance | 44–46 | `DONE` |
| 20 | Production Readiness and Release (`v1.0.0`) | 47–50 | `DONE` |

The full 50-commit sequential implementation log with exact SHAs is tracked in [COMMIT_PLAN.md](./COMMIT_PLAN.md).

---

## Contribution Guidelines

1. **Fork & Clone**: Fork `https://github.com/DDharm007/CYBER-LAB`, then clone your fork locally.
2. **Branch**: Create a focused branch (`feat/...`, `fix/...`, `docs/...`, `security/...`).
3. **Standards**:
   - TypeScript strict mode, ESLint clean, Prettier formatting.
   - Python 3.12+ with `ruff check backend/python migrations` passing.
   - Rust formatted via `cargo fmt --all`.
   - Maintain defensive guardrails: never weaken SSRF, CIDR allowlists, RBAC, or password zero-persistence rules.
4. **Tests**: Add unit/integration tests for every behaviour change and confirm `.\scripts\test-all.ps1` (or equivalent CI commands) passes.
5. **Commits**: Use Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, `docs(...): ...`).
6. **Pull Requests**: Describe the problem, implementation, verification commands run, and any screenshots for UI changes.
7. **Security Disclosures**: Do **not** file public issues with exploit details—report privately via GitHub Security Advisories for `DDharm007/CYBER-LAB` as outlined in [SECURITY.md](./SECURITY.md).

---

## License and Acknowledgements

- **License Status**: No root `LICENSE` file is currently included in the repository. Note that the Rust workspace manifest (`backend/rust/Cargo.toml`) specifies `license = "MIT"`. Until a root `LICENSE` file is added by the repository owner, default copyright applies to the project as a whole.
- **Acknowledgements**: Built on the open-source ecosystems of React, TypeScript, Vite, Tailwind CSS, TanStack Query, Zustand, Zod, Recharts, Lucide, FastAPI, Pydantic, SQLAlchemy, Alembic, Argon2id (`argon2-cffi`), PyJWT, Tokio, Axum, `ipnet`, `sha2`, PostgreSQL, Docker, and Nginx.
- **Related Documentation**: [ARCHITECTURE.md](./ARCHITECTURE.md) · [documentation/API_REFERENCE.md](./documentation/API_REFERENCE.md) · [documentation/TOOLS_GUIDE.md](./documentation/TOOLS_GUIDE.md) · [documentation/DEPLOYMENT.md](./documentation/DEPLOYMENT.md) · [CHANGELOG.md](./CHANGELOG.md) · [SECURITY.md](./SECURITY.md)
