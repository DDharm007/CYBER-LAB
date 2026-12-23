# CYBER//LAB — Deployment Guide (Container-Native)

CYBER//LAB deploys from a single monorepo using standard OCI containers and PostgreSQL 16.
No serverless function runtime is used because network scanning, file integrity monitoring, and SIEM correlation require persistent, long-lived worker processes.

## Services

| Service | Image Build | Port | Purpose |
|---|---|---|---|
| `frontend` | `infrastructure/Dockerfile.frontend` | `80` (mapped to `8080` locally) | Nginx serving the Vite production build and reverse-proxying `/api/` |
| `python-api` | `Dockerfile` | `8000` | Persistent FastAPI + Uvicorn REST API |
| `rust-engine` | `infrastructure/Dockerfile.rust` | `8090` (internal only) | Tokio + Axum worker for high-concurrency network & hashing tasks |
| `postgres` | `postgres:16-alpine` | `5432` | Primary relational database with persistent volume `cyberlab_pgdata` |

## Local Deployment with Docker Compose

1. Copy `.env.example` to `.env` and replace all placeholder secrets:
   ```bash
   cp .env.example .env
   ```
2. Build and start all services:
   ```bash
   docker compose up --build -d
   ```
3. Verify health endpoints:
   - Frontend: `http://localhost:8080/healthz`
   - Python API readiness: `http://localhost:8000/api/v1/ready`
   - Combined health (includes Rust probe): `http://localhost:8000/api/v1/health`

## Production Deployment Notes

- Run **PostgreSQL 16** using a managed database service or backed-up volume with TLS enabled (`sslmode=require`).
- Set `APP_ENV=production` and generate a cryptographically strong `JWT_SECRET_KEY` (>= 32 chars). The API refuses to start in production with a missing or weak secret.
- Keep `rust-engine` on a private internal network only; never expose port `8090` publicly. Set a strong shared `RUST_INTERNAL_TOKEN`.
- Place TLS termination (Caddy, Traefik, Nginx, or cloud load balancer) in front of the `frontend` container.
- Execute Alembic migrations (`alembic upgrade head`) during deployment before rolling out new API containers.
- Configure `CORS_ORIGINS` strictly to your deployed frontend origin(s).
- Configure `ALLOWED_SCAN_CIDRS` strictly to your explicitly authorised assessment ranges.
