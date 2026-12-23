# CYBER//LAB — API Reference

Base prefix: `/api/v1`

All endpoints return JSON unless downloading an exported file (`text/csv`, `text/markdown`, `application/pdf`, `application/json`).
Errors use the unified envelope:

```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable explanation",
    "details": {},
    "request_id": "uuid"
  }
}
```

Authentication uses `Authorization: Bearer <access_token>`. Roles and permissions are enforced server-side via RBAC (`admin`, `analyst`, `viewer`).

---

## Health & Readiness

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Public | Combined API + Rust engine health probe |
| `GET` | `/api/v1/ready` | Public | Database connectivity readiness probe |

## Authentication & Sessions (`/auth`)

Responses under `/api/v1/auth/*` include `Cache-Control: no-store` and `Pragma: no-cache`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/register` | Public | Register a user (first user receives `admin`) |
| `POST` | `/api/v1/auth/login` | Public | Authenticate with email/password, returns JWT pair |
| `POST` | `/api/v1/auth/refresh` | Public | Rotate refresh token and issue new JWT pair |
| `POST` | `/api/v1/auth/logout` | Public | Revoke the supplied refresh token session |
| `GET` | `/api/v1/auth/me` | Bearer | Current user profile & effective permissions |
| `GET` | `/api/v1/auth/sessions` | Bearer | List active and recent sessions for the caller |
| `DELETE` | `/api/v1/auth/sessions/{session_id}` | Bearer | Revoke an active session |

## Administration (`/admin`)

| Method | Path | Permission | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/admin/users` | `users:manage` | List all registered users |
| `PATCH` | `/api/v1/admin/users/{user_id}/role` | `users:manage` | Update user role (`admin` / `analyst` / `viewer`) |
| `GET` | `/api/v1/admin/audit-logs` | `audit:read` | Query sanitized audit trail |

## Dashboard (`/dashboard`)

| Method | Path | Permission | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/dashboard/overview` | `dashboard:read` | Live database KPI counts & recent activity |
| `GET` | `/api/v1/dashboard/analytics` | `dashboard:read` | Severity distribution and scan analytics |
| `GET` | `/api/v1/dashboard/tool-status` | `dashboard:read` | Availability status for all 10 security tools |

## Cross-Tool Platform & Reporting (`/platform`, `/reports`)

| Method | Path | Permission | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/platform/findings` | `dashboard:read` | Unified cross-tool findings (filterable by `severity`, `tool`) |
| `GET` | `/api/v1/platform/activity` | `dashboard:read` | Unified chronological operations & incident feed |
| `POST` | `/api/v1/reports/generate` | `reports:export` | Snapshot live DB data into a persistent report (`pdf`/`json`/`csv`/`markdown`) |
| `GET` | `/api/v1/reports` | `reports:read` | List archived security reports |
| `GET` | `/api/v1/reports/{report_id}/download` | `reports:read` | Download report in requested `?format=` (`pdf`, `json`, `csv`, `markdown`) |

## Tool 01 — Network Scanner (`/tools/network-scanner`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/validate` | Validate target IP/CIDR against allowlist policy |
| `POST` | `/scan` | Execute authorised host discovery & TCP scan (Rust engine w/ Python fallback) |
| `GET` | `/scans` | List scan session history |
| `GET` | `/scans/{scan_id}` | Detailed scan session results |
| `GET` | `/scans/{scan_id}/export` | Export scan results (`?format=json\|csv`) |

## Tool 02 — Password Analyzer (`/tools/password-analyzer`)

In-memory only — never persists, logs, or transmits submitted passwords. Includes `Cache-Control: no-store`.

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/analyze` | Entropy, composition, pattern, and dictionary strength evaluation |
| `POST` | `/generate` | CSPRNG password/passphrase generator |

## Tool 03 — Phishing Detector (`/tools/phishing-detector`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/analyze-url` | SSRF-guarded URL/domain/homograph inspection; feeds SIEM |
| `POST` | `/analyze-email` | Email header & indicator analysis; feeds SIEM |
| `GET` | `/history` | Previous phishing analyses |

## Tool 04 — Log Analyzer (`/tools/log-analyzer`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/analyze` | Streaming log upload or text analysis (max `MAX_UPLOAD_BYTES`) |
| `GET` | `/history` | Past analysis sessions |
| `GET` | `/analyses/{analysis_id}` | Detailed findings, IPs, and timeline buckets |
| `GET` | `/analyses/{analysis_id}/export` | Export analysis (`?format=json\|csv`) |

## Tool 05 — File Integrity Monitor (`/tools/file-integrity`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/baselines` | Hash directory (SHA-256) via Rust engine or Python fallback |
| `GET` | `/baselines` | List stored integrity baselines |
| `POST` | `/baselines/{baseline_name}/verify` | Detect new, modified, and deleted files; emits SIEM drift alert |
| `GET` | `/baselines/{baseline_name}/history` | Drift history for a baseline |
| `DELETE` | `/baselines/{baseline_name}` | Delete a baseline |

## Tool 06 — Mini SIEM (`/tools/siem`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/events` | Ingest a single normalised security event and run correlation rules |
| `POST` | `/events/batch` | Ingest a batch of security events |
| `GET` | `/events` | Query/filter security event stream |
| `GET` | `/alerts` | List correlated alerts (`SIEM-001`..`SIEM-005`) |
| `PATCH` | `/alerts/{alert_id}` | Update alert triage status |
| `POST` | `/alerts/{alert_id}/escalate` | Escalate alert into Incident Response with SHA-256 evidence |
| `GET` | `/rules` | List active correlation rules |
| `GET` | `/metrics` | Aggregated SIEM event and alert metrics |

## Tool 07 — Brute-Force Detector (`/tools/brute-force`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/analyze` | Sliding-window failed-login analysis and alert emission |
| `GET` | `/history` | Historical brute-force runs |
| `PATCH` | `/alerts/{threat_id}/false-positive` | Mark brute-force alert as false positive |

## Tool 08 — Vulnerability Assessment (`/tools/vulnerabilities`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/assess` | Match authorised asset inventory against local CVE catalog / optional NVD |
| `GET` | `/findings` | List vulnerability findings with confidence tiers |
| `PATCH` | `/findings/{finding_id}` | Update finding status |
| `GET` | `/assessments/{scan_id}/export` | Export assessment (`?format=json\|csv`) |

## Tool 09 — Python Port Scanner (`/tools/port-scanner`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/jobs` | Start configurable bounded-concurrency TCP scan job |
| `GET` | `/jobs` | List port scan jobs |
| `GET` | `/jobs/{job_id}` | Job progress, config, and port results |
| `POST` | `/jobs/{job_id}/cancel` | Cancel an active scan job |
| `GET` | `/jobs/{job_id}/export` | Export job results (`?format=json\|csv`) |

## Tool 10 — Incident Response (`/tools/incidents`)

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `` | Create a new incident (`INC-YYYY-NNNN`) |
| `GET` | `` | List incidents with status/severity filters |
| `GET` | `/{incident_id}` | Full incident details, evidence, checklists, timeline |
| `PATCH` | `/{incident_id}` | Update status, owner, checklists |
| `POST` | `/{incident_id}/evidence` | Attach evidence item (auto-computed SHA-256 hash) |
| `POST` | `/{incident_id}/notes` | Append timestamped investigation note |
| `GET` | `/{incident_id}/report` | Export incident report (`?format=json\|markdown`) |
