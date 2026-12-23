# CYBER//LAB — Operator Tools Guide

All 10 tools are strictly defensive and operate within explicit authorisation boundaries.

## Tool 01 — Network Scanner (`/tools/network-scanner`)
- **Purpose**: Discover authorised hosts and open TCP ports across private or explicitly allowlisted CIDR ranges.
- **Guardrails**: Explicit confirmation checkbox required; rejects public IPs outside `ALLOWED_SCAN_CIDRS`, cloud metadata addresses (`169.254.169.254`), and oversized CIDR prefixes.
- **Engine**: Delegates to Rust `network-engine` (`/internal/scan/tcp`) with automatic Python asyncio fallback when the Rust worker is offline.
- **Outputs**: Host/port state table, service identification, persistent scan history, JSON/CSV export.

## Tool 02 — Password Analyzer (`/tools/password-analyzer`)
- **Purpose**: Assess password entropy, character composition, common patterns, and local dictionary matches; generate CSPRNG passwords.
- **Guardrails**: Processed strictly in memory. Never stored in the database, never logged, never transmitted externally, and returned with `Cache-Control: no-store`.

## Tool 03 — Phishing Detector (`/tools/phishing-detector`)
- **Purpose**: Inspect suspicious URLs, punycode/homographs, IP-based URLs, and raw email headers.
- **Guardrails**: Strict SSRF guard prevents fetching private IPs, loopback, or cloud metadata endpoints. All URLs render defanged and non-clickable in the UI.
- **Integration**: High-risk URL and email findings emit normalised events into Mini SIEM (`SIEM-003`).

## Tool 04 — Log Analyzer (`/tools/log-analyzer`)
- **Purpose**: Parse uploaded or pasted system/web/auth logs (4 formats), detect failed logins and decoded web probes, extract IPs, and plot timelines.
- **Guardrails**: Streaming/chunked parsing with server-enforced `MAX_UPLOAD_BYTES` (returns HTTP `413`).
- **Integration**: Feeds suspicious log detections into Mini SIEM.

## Tool 05 — File Integrity Monitor (`/tools/file-integrity`)
- **Purpose**: Build SHA-256 directory baselines and detect `modified`, `new`, and `deleted` drift.
- **Guardrails**: Rejects path traversal (`../`) and honours optional `FIM_ALLOWED_ROOTS` allowlist.
- **Engine**: Uses Rust `network-engine` streaming hasher (`/internal/integrity/hash`) with Python streaming SHA-256 fallback.
- **Integration**: Integrity drift automatically triggers `SIEM-004` alerts.

## Tool 06 — Mini SIEM (`/tools/siem`)
- **Purpose**: Central event bus, normalisation layer, correlation engine (`SIEM-001`..`SIEM-005`), and alert triage console.
- **Integration**: One-click **Escalate** button converts any alert into an Incident Response record with the alert payload attached as SHA-256-hashed evidence.

## Tool 07 — Brute-Force Detector (`/tools/brute-force`)
- **Purpose**: Defensive authentication log analysis using sliding time windows, source IP aggregation, password-spray detection, and threshold alerts.
- **Features**: Configurable thresholds, allowlist handling, false-positive disposition, and SIEM integration.

## Tool 08 — Vulnerability Assessment (`/tools/vulnerabilities`)
- **Purpose**: Assess authorised component inventories against known CVEs using an offline CVE catalog plus optional NVD v2.0 API enrichment (`NVD_API_KEY`).
- **Transparency**: Clearly labels confidence tiers (`confirmed`, `potential`, `unverified`) alongside CVSS scores and remediation guidance.

## Tool 09 — Python Port Scanner (`/tools/port-scanner`)
- **Purpose**: Distinct configurable scanning engine focused on bounded concurrency, per-probe timeouts, rate delays, safe banner grabs, live progress, and job cancellation.
- **Guardrails**: Same target-policy validation and explicit authorisation confirmation as Tool 01.

## Tool 10 — Incident Response (`/tools/incidents`)
- **Purpose**: Central investigation workflow uniting escalated SIEM alerts and manual investigations (`INC-YYYY-NNNN`).
- **Features**: Severity/status lifecycle, SHA-256 evidence locker, investigation notes, chronological timeline, containment/remediation checklists, and Markdown/JSON report export.

## Cross-Tool Reporting & Keyboard Workflows
- **Reports & Analytics (`/reports`)**: Unified findings table, severity/tool Recharts bar charts, and persistent **PDF 1.4**, **JSON**, **CSV**, and **Markdown** report exports backed exclusively by real database records.
- **Keyboard Shortcuts**: Press `Ctrl+K` for the Command Palette, `?` for the shortcuts modal, or use navigation chords `G D` (Dashboard), `G S` (SIEM), `G I` (Incidents), and `G R` (Reports).
