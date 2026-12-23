# CYBER//LAB — Security Policy & Responsible Use

## 1. Defensive Mission

CYBER//LAB is strictly a **defensive cybersecurity intelligence and authorised security analysis platform**. It must only be used against systems, networks, logs, URLs, and files that you own or have explicit written authorisation to assess.

It intentionally does **not** include exploitation payloads, credential harvesting, malware generation, persistence mechanisms, or unrestricted arbitrary shell execution.

## 2. Threat Boundaries & Enforced Controls

### Network Target Authorisation (Tools 01, 08, 09)
- Every active network scan requires explicit user confirmation (`authorization_confirmed = true`).
- Targets are validated at both frontend and backend (and in Rust `shared-core`) against configured `ALLOWED_SCAN_CIDRS`.
- Cloud instance metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) are unconditionally blocked.
- Maximum CIDR expansion is bounded (IPv4 `/24`, max 256 addresses) with rate limiting and bounded concurrency.

### SSRF Protection (Tool 03 — Phishing Detector)
- URL inspection validates schemes (`http`/`https` only), resolves hostnames safely, and blocks loopback, link-local, RFC 1918 private networks, multicast, reserved ranges, and cloud metadata endpoints for outbound redirect analysis.
- Suspicious URLs are never automatically opened in the user's browser.

### Password & Secret Hygiene (Tool 02 & Platform-Wide)
- Passwords submitted to Tool 02 are processed strictly in memory, never persisted to the database, never written to logs, and never sent to third-party services.
- User account passwords are hashed using **Argon2id**.
- Structured JSON logging filters and redacts keys containing `password`, `token`, `authorization`, `secret`, `api_key`, or `cookie`.
- Production startup fails fast if `JWT_SECRET_KEY` is missing, default, or shorter than 32 characters.

### File Upload & Path Safety (Tools 04, 05, 10)
- Upload sizes are capped by `MAX_UPLOAD_BYTES` (default 10 MB).
- Large log files are parsed via streaming/chunked readers to prevent memory exhaustion.
- File Integrity Monitor validates canonical paths and rejects path traversal (`..`).

### Authentication, RBAC & Audit Logging
- Short-lived JWT access tokens (30 min default) with rotating refresh tokens (7 days) backed by revocable server-side sessions.
- Role-based access control (`admin`, `analyst`, `viewer`) enforced via FastAPI dependencies on every protected endpoint.
- Sliding-window rate limiting protects authentication endpoints against brute-force attempts.
- Security-relevant events (login success/failure, registration, logout, session revocation, role changes) emit sanitized audit log records.

### HTTP & API Security
- Parameterized SQL queries exclusively via SQLAlchemy 2 ORM (zero string-interpolated SQL).
- Security response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`.
- Strict CORS origin allowlist from `CORS_ORIGINS`.
- Container images run as non-root users.

## 3. Reporting a Vulnerability

If you discover a security vulnerability in CYBER//LAB, please do **not** open a public issue with exploit details. Report it privately to the repository maintainer via GitHub Security Advisories for `DDharm007/CYBER-LAB`, including reproduction steps, affected component, and suggested remediation.
